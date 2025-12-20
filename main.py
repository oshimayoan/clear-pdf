from pathlib import Path
import hashlib
from datetime import datetime

from fastapi import FastAPI, File, UploadFile, HTTPException, Depends, Form
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from pydantic import BaseModel
from protect import add_password_to_pdf, remove_password_from_pdf

app = FastAPI()

# Serve static files from the 'web' directory
app.mount("/static", StaticFiles(directory="web"), name="static")

# Create uploads directory if it doesn't exist
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


def cleanup_original_file(file_path: Path):
    """
    Safely delete a file from the filesystem.
    """
    try:
        if file_path.exists():
            file_path.unlink()
    except Exception as e:
        print(f"Warning: Could not delete original file {file_path}: {e}")


def error_fragment(message: str, reload_button: bool = True):
    """
    Return a premium HTML fragment for error messages.
    """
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
                {message}
            </p>
        </div>
        {reload_html}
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
    """
    Upload a PDF file to the server.
    
    Args:
        file: The PDF file to upload
        
    Returns:
        JSON response with file information including both hash and original filename
    """
    # Validate file type
    if not file.filename.endswith('.pdf'):
        raise HTTPException(
            status_code=400,
            detail="Only PDF files are allowed"
        )
    
    # Validate content type
    if file.content_type != 'application/pdf':
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Must be a PDF file"
        )
    
    try:
        # Read file content
        file_content = await file.read()
        
        # Generate hash-based filename using SHA-256
        hash_object = hashlib.sha256()
        hash_object.update(file_content)
        hash_object.update(datetime.now().isoformat().encode())  # Add timestamp for uniqueness
        hash_filename = hash_object.hexdigest() + '.pdf'
        
        # Create file path with hash filename
        file_path = UPLOAD_DIR / hash_filename
        
        # Save the uploaded file with hash filename
        with file_path.open("wb") as buffer:
            buffer.write(file_content)
        
        return JSONResponse(
            status_code=200,
            content={
                "message": "PDF uploaded successfully",
                "original_filename": file.filename,
                "hash_filename": hash_filename,
                "file_path": str(file_path),
                "file_size": file_path.stat().st_size
            }
        )
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error uploading file: {str(e)}"
        )
    finally:
        await file.close()


# Request model for password protection
class PasswordProtectRequest(BaseModel):
    hash_filename: str
    password: str


@app.post("/pdf/password/add/")
async def add_password(request: PasswordProtectRequest):
    """
    Add password protection to an uploaded PDF file.
    
    Args:
        request: Contains hash_filename and password
        
    Returns:
        JSON response with download link for the locked PDF
    """
    # Validate hash filename format
    if not request.hash_filename.endswith('.pdf'):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename format. Must be a PDF file"
        )
    
    # Check if the file exists
    input_file_path = UPLOAD_DIR / request.hash_filename
    if not input_file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="The requested file could not be found."
        )
    
    try:
        # Generate a new hash filename for the locked PDF
        hash_object = hashlib.sha256()
        hash_object.update(request.hash_filename.encode())
        hash_object.update(b"_locked")
        hash_object.update(datetime.now().isoformat().encode())
        locked_hash_filename = hash_object.hexdigest() + '_locked.pdf'
        
        # Create output file path
        output_file_path = UPLOAD_DIR / locked_hash_filename
        
        # Add password protection to the PDF
        add_password_to_pdf(
            str(input_file_path),
            str(output_file_path),
            request.password
        )
        
        # Remove the original file after the new one is generated
        cleanup_original_file(input_file_path)
        
        # Generate download link
        download_link = f"/download/{locked_hash_filename}"
        
        return JSONResponse(
            status_code=200,
            content={
                "message": "Password added successfully",
                "original_hash_filename": request.hash_filename,
                "locked_hash_filename": locked_hash_filename,
                "download_link": download_link,
                "file_size": output_file_path.stat().st_size
            }
        )
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error adding password to PDF: {str(e)}"
        )


@app.post("/pdf/password/remove/")
async def remove_password(request: PasswordProtectRequest):
    """
    Remove password protection from a PDF file.
    
    Args:
        request: Contains hash_filename and password
        
    Returns:
        JSON response with download link for the unlocked PDF
    """
    # Validate hash filename format
    if not request.hash_filename.endswith('.pdf'):
        raise HTTPException(
            status_code=400,
            detail="Invalid filename format. Must be a PDF file"
        )
    
    # Check if the file exists
    input_file_path = UPLOAD_DIR / request.hash_filename
    if not input_file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="The requested file could not be found."
        )
    
    try:
        # Generate a new hash filename for the unlocked PDF
        hash_object = hashlib.sha256()
        hash_object.update(request.hash_filename.encode())
        hash_object.update(b"_unlocked")
        hash_object.update(datetime.now().isoformat().encode())
        unlocked_hash_filename = hash_object.hexdigest() + '_unlocked.pdf'
        
        # Create output file path
        output_file_path = UPLOAD_DIR / unlocked_hash_filename
        
        # Remove password protection from the PDF
        remove_password_from_pdf(
            str(input_file_path),
            str(output_file_path),
            request.password
        )
        
        # Remove the original file after the new one is generated
        cleanup_original_file(input_file_path)
        
        # Generate download link
        download_link = f"/download/{unlocked_hash_filename}"
        
        return JSONResponse(
            status_code=200,
            content={
                "message": "Password removed successfully",
                "original_hash_filename": request.hash_filename,
                "unlocked_hash_filename": unlocked_hash_filename,
                "download_link": download_link,
                "file_size": output_file_path.stat().st_size
            }
        )
    
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error removing password from PDF: {str(e)}"
        )


@app.get("/pdf/download/{filename}")
async def download_file(filename: str):
    """
    Download a file from the uploads directory.
    
    Args:
        filename: The hash filename to download
        
    Returns:
        File response for download
    """
    file_path = UPLOAD_DIR / filename
    
    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail="File not found"
        )
    
    return FileResponse(
        path=file_path,
        filename=filename,
        media_type='application/pdf'
    )


# HTMX Endpoints
@app.post("/pdf/upload/hx", response_class=HTMLResponse)
async def upload_pdf_hx(file: UploadFile = File(...)):
    try:
        response = await upload_pdf(file)
        import json
        data = json.loads(response.body)
        hash_filename = data["hash_filename"]
        original_filename = data["original_filename"]
        
        return f"""
        <div id="step-2" class="animate-in fade-in duration-500">
            <h2 class="text-2xl font-bold mb-6 text-white text-center">Select Action for "{original_filename}"</h2>
            <input type="hidden" id="current-hash" value="{hash_filename}">
            
            <div class="flex p-1 bg-white/5 rounded-xl mb-6 backdrop-blur-sm border border-white/10">
                <button class="flex-1 py-2 px-4 rounded-lg text-sm font-semibold transition-all duration-200 bg-white/10 text-white shadow-lg" 
                        id="tab-btn-add" 
                        onclick="switchTab('add-pass')">Add Password</button>
                <button class="flex-1 py-2 px-4 rounded-lg text-sm font-semibold transition-all duration-200 text-gray-400 hover:text-white" 
                        id="tab-btn-remove" 
                        onclick="switchTab('remove-pass')">Remove Password</button>
            </div>

            <div id="add-pass" class="tab-content">
                <form hx-post="/pdf/password/add/hx" hx-target="#step-2" hx-swap="outerHTML" class="space-y-4">
                    <input type="hidden" name="hash_filename" value="{hash_filename}">
                    <div class="space-y-2">
                        <label class="block text-xs font-medium text-gray-400 uppercase tracking-wider ml-1">New Password</label>
                        <input type="password" name="password" minlength="6" required placeholder="••••••••" 
                               class="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-[#900]/50 focus:border-[#900] transition-all">
                    </div>
                    <button type="submit" class="w-full bg-[#900] hover:bg-[#b00] text-white font-bold py-3 rounded-xl shadow-lg shadow-[#900]/20 transition-all active:scale-[0.98]">
                        Add Protection
                    </button>
                </form>
            </div>

            <div id="remove-pass" class="tab-content hidden">
                <form hx-post="/pdf/password/remove/hx" hx-target="#step-2" hx-swap="outerHTML" class="space-y-4">
                    <input type="hidden" name="hash_filename" value="{hash_filename}">
                    <div class="space-y-2">
                        <label class="block text-xs font-medium text-gray-400 uppercase tracking-wider ml-1">Current Password</label>
                        <input type="password" name="password" minlength="6" required placeholder="••••••••" 
                               class="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:ring-2 focus:ring-[#900]/50 focus:border-[#900] transition-all">
                    </div>
                    <button type="submit" class="w-full bg-[#900] hover:bg-[#b00] text-white font-bold py-3 rounded-xl shadow-lg shadow-[#900]/20 transition-all active:scale-[0.98]">
                        Remove Protection
                    </button>
                </form>
            </div>
        </div>
        """
    except HTTPException as e:
        return error_fragment(e.detail)
    except Exception as e:
        return error_fragment(f"Unexpected error: {str(e)}")


@app.post("/pdf/password/add/hx", response_class=HTMLResponse)
async def add_password_hx(hash_filename: str = Form(...), password: str = Form(...)):
    try:
        request = PasswordProtectRequest(hash_filename=hash_filename, password=password)
        response = await add_password(request)
        import json
        data = json.loads(response.body)
        download_link = data["download_link"]
        
        return f"""
        <div id="step-3" class="animate-in zoom-in duration-500 mt-8 p-8 bg-white/5 backdrop-blur-md rounded-3xl border border-white/10 text-center shadow-2xl">
            <div class="w-16 h-16 bg-emerald-500/20 text-emerald-500 rounded-full flex items-center justify-center text-3xl mx-auto mb-6 shadow-inner border border-emerald-500/30">
                ✓
            </div>
            <h3 class="text-xl font-bold mb-2 text-white">Protection Added!</h3>
            <p class="mb-6 text-gray-400">Your PDF is now encrypted and secure.</p>
            <a href="/pdf{download_link}" class="block w-full bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-3 rounded-xl shadow-lg shadow-emerald-500/20 transition-all active:scale-[0.98]" download>
                Download Protected PDF
            </a>
            <button onclick="window.location.reload()" class="mt-6 text-sm text-gray-500 hover:text-white transition-colors flex items-center justify-center w-full gap-2">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path></svg>
                Start Over
            </button>
        </div>
        """
    except HTTPException as e:
        return error_fragment(e.detail)
    except Exception as e:
        return error_fragment(str(e))


@app.post("/pdf/password/remove/hx", response_class=HTMLResponse)
async def remove_password_hx(hash_filename: str = Form(...), password: str = Form(...)):
    try:
        request = PasswordProtectRequest(hash_filename=hash_filename, password=password)
        response = await remove_password(request)
        import json
        data = json.loads(response.body)
        download_link = data["download_link"]
        
        return f"""
        <div id="step-3" class="animate-in zoom-in duration-500 mt-8 p-8 bg-white/5 backdrop-blur-md rounded-3xl border border-white/10 text-center shadow-2xl">
            <div class="w-16 h-16 bg-emerald-500/20 text-emerald-500 rounded-full flex items-center justify-center text-3xl mx-auto mb-6 shadow-inner border border-emerald-500/30">
                ✓
            </div>
            <h3 class="text-xl font-bold mb-2 text-white">Password Removed!</h3>
            <p class="mb-6 text-gray-400">Your PDF is now unlocked and ready.</p>
            <a href="/pdf{download_link}" class="block w-full bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-3 rounded-xl shadow-lg shadow-emerald-500/20 transition-all active:scale-[0.98]" download>
                Download Unlocked PDF
            </a>
            <button onclick="window.location.reload()" class="mt-6 text-sm text-gray-500 hover:text-white transition-colors flex items-center justify-center w-full gap-2">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path></svg>
                Start Over
            </button>
        </div>
        """
    except HTTPException as e:
        return error_fragment(e.detail)
    except Exception as e:
        return error_fragment(str(e))
