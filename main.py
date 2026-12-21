import hashlib
import html
import io
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import quote, urlencode
from uuid import uuid4

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from protect import add_password_to_pdf, remove_password_from_pdf

app = FastAPI()

# Serve static files from the 'web' directory
app.mount("/static", StaticFiles(directory="web"), name="static")

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

PDF_CONTENT_TYPE = "application/pdf"
PDF_EXTENSION = ".pdf"
ZIP_FILENAME = "clearpdf.zip"
UNNAMED_FILE = "Unnamed file"

INPUT_NAME_PATTERN = re.compile(r"[0-9a-f]{64}(?:_locked|_unlocked)?\.pdf")
OUTPUT_NAME_PATTERN = re.compile(r"[0-9a-f]{64}_(?:locked|unlocked)\.pdf")

STATUS_BAD_REQUEST = 400
STATUS_NOT_FOUND = 404
STATUS_SERVER_ERROR = 500

Action = Literal["add", "remove"]


@dataclass(frozen=True)
class ActionSpec:
    protect: Callable[[str, str, str], None]
    output_suffix: str
    tab_label: str
    password_label: str
    submit_label: str
    done_title: str
    done_state: str
    json_message: str


ACTIONS: dict[Action, ActionSpec] = {
    "add": ActionSpec(
        protect=add_password_to_pdf,
        output_suffix="_locked",
        tab_label="Add Password",
        password_label="New Password",
        submit_label="Add Protection",
        done_title="Protection Added!",
        done_state="encrypted and secure",
        json_message="Password added successfully",
    ),
    "remove": ActionSpec(
        protect=remove_password_from_pdf,
        output_suffix="_unlocked",
        tab_label="Remove Password",
        password_label="Current Password",
        submit_label="Remove Protection",
        done_title="Password Removed!",
        done_state="unlocked and ready",
        json_message="Password removed successfully",
    ),
}


@dataclass(frozen=True)
class UploadedFile:
    original_filename: str
    hash_filename: str


@dataclass(frozen=True)
class ProcessedFile:
    original_filename: str
    download_link: str
    hash_filename: str


@dataclass(frozen=True)
class FailedFile:
    original_filename: str
    error: str
    status_code: int = STATUS_BAD_REQUEST


FileResult = ProcessedFile | FailedFile


def escape(text: str) -> str:
    return html.escape(text, quote=True)


def pluralize(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def hash_name(*parts: bytes) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    # NOTE: uuid keeps names unique when the same content is uploaded twice
    digest.update(uuid4().bytes)
    return digest.hexdigest()


def readable_pdf_name(name: str | None, fallback: str) -> str:
    base_name = (name or "").replace("\\", "/").split("/")[-1].strip()
    if not base_name:
        return fallback
    if base_name.lower().endswith(PDF_EXTENSION):
        return base_name
    return base_name + PDF_EXTENSION


def unique_names(names: list[str]) -> list[str]:
    used: set[str] = set()
    result: list[str] = []
    for name in names:
        stem = name[: -len(PDF_EXTENSION)]
        candidate = name
        counter = 1
        while candidate.lower() in used:
            candidate = f"{stem} ({counter}){PDF_EXTENSION}"
            counter += 1
        used.add(candidate.lower())
        result.append(candidate)
    return result


def build_download_link(hash_filename: str, original_filename: str) -> str:
    return f"/pdf/download/{hash_filename}?name={quote(original_filename, safe='')}"


def build_zip_link(results: list[ProcessedFile]) -> str:
    params = [
        param
        for result in results
        for param in (("files", result.hash_filename), ("names", result.original_filename))
    ]
    return f"/pdf/download/zip?{urlencode(params)}"


def cleanup_original_file(file_path: Path) -> None:
    try:
        file_path.unlink(missing_ok=True)
    except OSError as error:
        print(f"Warning: Could not delete original file {file_path}: {error}")


async def save_upload(file: UploadFile) -> UploadedFile | FailedFile:
    original_filename = file.filename or UNNAMED_FILE
    try:
        if not original_filename.lower().endswith(PDF_EXTENSION):
            return FailedFile(original_filename, "Only PDF files are allowed")
        if file.content_type != PDF_CONTENT_TYPE:
            return FailedFile(original_filename, "Invalid file type. Must be a PDF file")

        content = await file.read()
        hash_filename = hash_name(content) + PDF_EXTENSION
        (UPLOAD_DIR / hash_filename).write_bytes(content)
        return UploadedFile(original_filename, hash_filename)
    except OSError as error:
        return FailedFile(
            original_filename, f"Error uploading file: {error}", STATUS_SERVER_ERROR
        )
    finally:
        await file.close()


def process_file(uploaded: UploadedFile, password: str, action: Action) -> FileResult:
    original_filename = uploaded.original_filename
    if not INPUT_NAME_PATTERN.fullmatch(uploaded.hash_filename):
        return FailedFile(original_filename, "Invalid file reference")

    input_path = UPLOAD_DIR / uploaded.hash_filename
    if not input_path.exists():
        return FailedFile(
            original_filename,
            "The requested file could not be found.",
            STATUS_NOT_FOUND,
        )

    spec = ACTIONS[action]
    output_filename = (
        hash_name(uploaded.hash_filename.encode(), spec.output_suffix.encode())
        + spec.output_suffix
        + PDF_EXTENSION
    )
    output_path = UPLOAD_DIR / output_filename
    try:
        spec.protect(str(input_path), str(output_path), password)
    except ValueError as error:
        output_path.unlink(missing_ok=True)
        return FailedFile(original_filename, str(error))
    except Exception as error:
        # Any other failure (corrupt PDF, disk error) must stay isolated to this file
        output_path.unlink(missing_ok=True)
        return FailedFile(original_filename, f"Could not process this PDF: {error}")

    cleanup_original_file(input_path)
    return ProcessedFile(
        original_filename=original_filename,
        download_link=build_download_link(output_filename, original_filename),
        hash_filename=output_filename,
    )


def error_fragment(message: str, reload_button: bool = True) -> str:
    reload_html = ""
    if reload_button:
        reload_html = """
        <button onclick="window.location.reload()" class="mt-6 text-xs font-bold text-red-400 hover:text-red-300 transition-colors uppercase tracking-[0.2em] flex items-center justify-center w-full gap-2 group">
            <svg class="w-4 h-4 transition-transform group-hover:rotate-180 duration-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path>
            </svg>
            Try Again
        </button>
        """

    return f"""
    <div class="animate-in fade-in zoom-in-95 duration-300 text-center py-4">
        <div class="w-20 h-20 bg-red-500/10 text-red-500 rounded-full flex items-center justify-center text-3xl mx-auto mb-6 shadow-[0_0_30px_rgba(239,68,68,0.2)] border border-red-500/20 font-black animate-pulse">
            !
        </div>
        <h4 class="text-sm font-black text-red-500 uppercase tracking-[0.4em] mb-4 leading-none">Operation Failed</h4>
        <div class="px-2">
            <p class="text-white/90 text-sm leading-relaxed font-semibold bg-white/5 p-4 rounded-2xl border border-white/5 shadow-inner mb-6 mx-auto max-w-[280px]">
                {escape(message)}
            </p>
        </div>
        {reload_html}
    </div>
    """


def render_file_row(name: str, detail_html: str) -> str:
    return f"""
        <li class="flex items-center justify-between gap-3 px-4 py-3 bg-white/5 rounded-xl border border-white/10 text-left">
            <span class="text-sm font-semibold text-white truncate" title="{escape(name)}">{escape(name)}</span>
            {detail_html}
        </li>
    """


def render_uploaded_row(uploaded: UploadedFile) -> str:
    return render_file_row(
        uploaded.original_filename,
        '<span class="text-xs font-medium text-gray-400 shrink-0">Ready</span>',
    )


def render_skipped_row(failed: FailedFile) -> str:
    return render_file_row(
        failed.original_filename,
        f'<span class="text-xs font-medium text-red-400 shrink-0 text-right">Skipped: {escape(failed.error)}</span>',
    )


def render_result_row(result: FileResult) -> str:
    if isinstance(result, FailedFile):
        return render_file_row(
            result.original_filename,
            f'<span class="text-xs font-medium text-red-400 shrink-0 text-right">{escape(result.error)}</span>',
        )

    return render_file_row(
        result.original_filename,
        f'<a href="{escape(result.download_link)}" class="text-xs font-bold text-emerald-400 hover:text-emerald-300 shrink-0 transition-colors" download>Download</a>',
    )


def render_file_list(rows: list[str]) -> str:
    return f'<ul class="space-y-2 max-h-80 overflow-y-auto pr-1">{"".join(rows)}</ul>'


def render_hidden_inputs(uploaded_files: list[UploadedFile]) -> str:
    return "".join(
        f'<input type="hidden" name="hash_filenames" value="{escape(uploaded.hash_filename)}">'
        f'<input type="hidden" name="original_filenames" value="{escape(uploaded.original_filename)}">'
        for uploaded in uploaded_files
    )


def render_action_tab(action: Action, is_active: bool) -> str:
    state_classes = (
        "bg-white/10 text-white shadow-lg"
        if is_active
        else "text-gray-400 hover:text-white"
    )
    return f"""
                <button class="flex-1 py-2 px-4 rounded-lg text-sm font-semibold transition-all duration-200 {state_classes}"
                        id="tab-btn-{action}"
                        onclick="switchTab('{action}-pass')">{ACTIONS[action].tab_label}</button>
    """


def render_action_form(action: Action, hidden_inputs: str, is_active: bool) -> str:
    spec = ACTIONS[action]
    hidden_class = "" if is_active else " hidden"
    return f"""
            <div id="{action}-pass" class="tab-content{hidden_class}">
                <form hx-post="/pdf/password/{action}/hx" hx-target="#step-2" hx-swap="outerHTML" class="space-y-4">
                    {hidden_inputs}
                    <div class="space-y-2">
                        <label class="block text-xs font-medium text-gray-400 uppercase tracking-wider ml-1">{spec.password_label}</label>
                        <input type="password" name="password" minlength="6" required placeholder="••••••••"
                               class="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-[#900]/50 focus:border-[#900] transition-all">
                    </div>
                    <button type="submit" class="w-full bg-[#900] hover:bg-[#b00] text-white font-bold py-3 rounded-xl shadow-lg shadow-[#900]/20 transition-all active:scale-[0.98]">
                        {spec.submit_label}
                    </button>
                </form>
            </div>
    """


def render_step_2(uploaded_files: list[UploadedFile], skipped_files: list[FailedFile]) -> str:
    heading = (
        f'Select Action for "{escape(uploaded_files[0].original_filename)}"'
        if len(uploaded_files) == 1 and not skipped_files
        else f"Select Action for {len(uploaded_files)} {pluralize(len(uploaded_files), 'file', 'files')}"
    )
    file_list = (
        render_file_list(
            [render_uploaded_row(uploaded) for uploaded in uploaded_files]
            + [render_skipped_row(failed) for failed in skipped_files]
        )
        if len(uploaded_files) + len(skipped_files) > 1
        else ""
    )
    hidden_inputs = render_hidden_inputs(uploaded_files)
    actions = list(ACTIONS)
    tabs = "".join(render_action_tab(action, index == 0) for index, action in enumerate(actions))
    forms = "".join(
        render_action_form(action, hidden_inputs, index == 0)
        for index, action in enumerate(actions)
    )

    return f"""
        <div id="step-2" class="animate-in fade-in duration-500">
            <h2 class="text-2xl font-bold mb-6 text-white text-center break-words">{heading}</h2>
            <div class="mb-6">{file_list}</div>

            <div class="flex p-1 bg-white/5 rounded-xl mb-6 backdrop-blur-sm border border-white/10">
                {tabs}
            </div>
            {forms}
        </div>
    """


def render_step_3(action: Action, results: list[FileResult]) -> str:
    spec = ACTIONS[action]
    processed = [result for result in results if isinstance(result, ProcessedFile)]
    succeeded_count = len(processed)
    total_count = len(results)

    if succeeded_count == 0:
        icon_classes = "bg-red-500/20 text-red-500 border-red-500/30"
        icon = "!"
        title = "Operation Failed"
        message = "None of your files could be processed."
    elif succeeded_count == total_count:
        icon_classes = "bg-emerald-500/20 text-emerald-500 border-emerald-500/30"
        icon = "✓"
        title = spec.done_title
        noun = pluralize(total_count, "PDF is", "PDFs are")
        message = f"Your {noun} now {spec.done_state}."
    else:
        icon_classes = "bg-emerald-500/20 text-emerald-500 border-emerald-500/30"
        icon = "✓"
        title = "Partially Completed"
        message = f"{succeeded_count} of {total_count} files were processed."

    zip_button = (
        f"""
            <a href="{escape(build_zip_link(processed))}" class="block w-full mt-6 bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-3 rounded-xl shadow-lg shadow-emerald-500/20 transition-all active:scale-[0.98]" download>
                Download all (.zip)
            </a>
        """
        if succeeded_count >= 2
        else ""
    )

    return f"""
        <div id="step-3" class="animate-in zoom-in duration-500 mt-8 p-8 bg-white/5 backdrop-blur-md rounded-3xl border border-white/10 text-center shadow-2xl">
            <div class="w-16 h-16 {icon_classes} rounded-full flex items-center justify-center text-3xl mx-auto mb-6 shadow-inner border">
                {icon}
            </div>
            <h3 class="text-xl font-bold mb-2 text-white">{title}</h3>
            <p class="mb-6 text-gray-400">{message}</p>
            {render_file_list([render_result_row(result) for result in results])}
            {zip_button}
            <button onclick="window.location.reload()" class="mt-6 text-sm text-gray-500 hover:text-white transition-colors flex items-center justify-center w-full gap-2">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path></svg>
                Start Over
            </button>
        </div>
    """


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return FileResponse("web/favicon.png")


@app.get("/", response_class=HTMLResponse)
def read_root():
    index_path = Path("web/index.html")
    if index_path.exists():
        return index_path.read_text()
    return "<h1>ClearPDF API is running. Create web/index.html to see the UI.</h1>"


@app.post("/pdf/upload/")
async def upload_pdf(file: UploadFile = File(...)):
    result = await save_upload(file)
    if isinstance(result, FailedFile):
        raise HTTPException(status_code=result.status_code, detail=result.error)

    file_path = UPLOAD_DIR / result.hash_filename
    return JSONResponse(
        status_code=200,
        content={
            "message": "PDF uploaded successfully",
            "original_filename": result.original_filename,
            "hash_filename": result.hash_filename,
            "file_path": str(file_path),
            "file_size": file_path.stat().st_size,
        },
    )


class PasswordProtectRequest(BaseModel):
    hash_filename: str
    password: str


@app.post("/pdf/password/{action}/")
def change_password(action: Action, request: PasswordProtectRequest):
    uploaded = UploadedFile(request.hash_filename, request.hash_filename)
    result = process_file(uploaded, request.password, action)
    if isinstance(result, FailedFile):
        raise HTTPException(status_code=result.status_code, detail=result.error)

    spec = ACTIONS[action]
    output_key = f"{spec.output_suffix.lstrip('_')}_hash_filename"
    return JSONResponse(
        status_code=200,
        content={
            "message": spec.json_message,
            "original_hash_filename": request.hash_filename,
            output_key: result.hash_filename,
            "download_link": f"/pdf/download/{result.hash_filename}",
            "file_size": (UPLOAD_DIR / result.hash_filename).stat().st_size,
        },
    )


def read_output_path(filename: str) -> Path:
    if not OUTPUT_NAME_PATTERN.fullmatch(filename):
        raise HTTPException(status_code=STATUS_BAD_REQUEST, detail="Invalid filename")

    file_path = UPLOAD_DIR / filename
    if not file_path.exists():
        raise HTTPException(status_code=STATUS_NOT_FOUND, detail="File not found")
    return file_path


# NOTE: must be declared before /pdf/download/{filename} or "zip" is read as a filename
@app.get("/pdf/download/zip")
def download_zip(
    files: list[str] = Query(...),
    names: list[str] = Query(default=[]),
):
    paths = [read_output_path(filename) for filename in files]
    readable_names = unique_names(
        [
            readable_pdf_name(names[index] if index < len(names) else None, filename)
            for index, filename in enumerate(files)
        ]
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, readable_name in zip(paths, readable_names):
            archive.write(path, arcname=readable_name)

    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{ZIP_FILENAME}"'},
    )


@app.get("/pdf/download/{filename}")
def download_file(filename: str, name: str | None = None):
    file_path = read_output_path(filename)
    return FileResponse(
        path=file_path,
        filename=readable_pdf_name(name, fallback=filename),
        media_type=PDF_CONTENT_TYPE,
    )


# HTMX Endpoints
@app.post("/pdf/upload/hx", response_class=HTMLResponse)
async def upload_pdf_hx(files: list[UploadFile] = File(...)):
    results = [await save_upload(file) for file in files]
    uploaded_files = [result for result in results if isinstance(result, UploadedFile)]
    skipped_files = [result for result in results if isinstance(result, FailedFile)]

    if not uploaded_files:
        return error_fragment(
            skipped_files[0].error
            if len(skipped_files) == 1
            else "None of the selected files are valid PDFs"
        )

    return render_step_2(uploaded_files, skipped_files)


@app.post("/pdf/password/{action}/hx", response_class=HTMLResponse)
def change_password_hx(
    action: Action,
    hash_filenames: list[str] = Form(...),
    original_filenames: list[str] = Form(...),
    password: str = Form(...),
):
    if len(hash_filenames) != len(original_filenames):
        return error_fragment("The file list is out of sync. Please upload your files again.")

    results = [
        process_file(UploadedFile(original_filename, hash_filename), password, action)
        for original_filename, hash_filename in zip(original_filenames, hash_filenames)
    ]
    return render_step_3(action, results)
