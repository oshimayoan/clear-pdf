import html
import io
import re
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader, PdfWriter

import main

PASSWORD = "secret1"
OTHER_PASSWORD = "secret2"
PDF_TYPE = "application/pdf"
HASH_PATTERN = r"[0-9a-f]{64}(?:_locked|_unlocked)?\.pdf"


def make_pdf(password: str | None = None) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    if password:
        writer.encrypt(user_password=password, algorithm="AES-256")
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def pdf_part(name: str, content: bytes) -> tuple[str, tuple[str, bytes, str]]:
    return ("files", (name, content, PDF_TYPE))


def text_part(name: str) -> tuple[str, tuple[str, bytes, str]]:
    return ("files", (name, b"just notes", "text/plain"))


def open_pdf(content: bytes, password: str | None = None) -> PdfReader:
    reader = PdfReader(io.BytesIO(content))
    if password:
        assert reader.decrypt(password)
    return reader


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    return TestClient(main.app)


def read_values(page: str, field: str) -> list[str]:
    return [
        html.unescape(value)
        for value in re.findall(rf'name="{field}" value="([^"]*)"', page)
    ]


def read_download_links(page: str) -> list[str]:
    return [
        html.unescape(link)
        for link in re.findall(rf'href="(/pdf/download/{HASH_PATTERN}\?[^"]*)"', page)
    ]


def read_zip_links(page: str) -> list[str]:
    return [
        html.unescape(link)
        for link in re.findall(r'href="(/pdf/download/zip\?[^"]*)"', page)
    ]


def upload_files(client: TestClient, parts: list) -> str:
    response = client.post("/pdf/upload/hx", files=parts)
    assert response.status_code == 200
    return response.text


def read_first_form_values(page: str, field: str) -> list[str]:
    values = read_values(page, field)
    return values[: len(values) // main_form_count(page)]


def main_form_count(page: str) -> int:
    return page.count("<form ")


def batch_form(step_2: str, password: str) -> dict[str, str | list[str]]:
    return {
        "hash_filenames": read_first_form_values(step_2, "hash_filenames"),
        "original_filenames": read_first_form_values(step_2, "original_filenames"),
        "password": password,
    }


def upload_and_process(
    client: TestClient, parts: list, action: str, password: str
) -> str:
    step_2 = upload_files(client, parts)
    response = client.post(f"/pdf/password/{action}/hx", data=batch_form(step_2, password))
    assert response.status_code == 200
    return response.text


def test_batch_upload_lists_valid_pdfs_and_skips_other_files(client: TestClient):
    step_2 = upload_files(
        client,
        [
            pdf_part("first.pdf", make_pdf()),
            pdf_part("second.pdf", make_pdf()),
            text_part("notes.txt"),
        ],
    )

    assert "Select Action for 2 files" in step_2
    assert set(read_values(step_2, "original_filenames")) == {"first.pdf", "second.pdf"}
    assert len(set(read_values(step_2, "hash_filenames"))) == 2
    assert step_2.count("Skipped: Only PDF files are allowed") == 1
    assert "notes.txt" in step_2


def test_single_upload_heading_names_the_file(client: TestClient):
    step_2 = upload_files(client, [pdf_part("only.pdf", make_pdf())])

    assert 'Select Action for "only.pdf"' in step_2


def test_upload_with_no_valid_pdf_shows_an_error(client: TestClient):
    page = upload_files(client, [text_part("notes.txt"), text_part("more.txt")])

    assert "Operation Failed" in page
    assert "None of the selected files are valid PDFs" in page


def test_upload_rejects_pdf_name_with_wrong_content_type(client: TestClient):
    page = upload_files(client, [("files", ("fake.pdf", b"text", "text/plain"))])

    assert "Invalid file type. Must be a PDF file" in page


def test_same_file_uploaded_twice_gets_distinct_stored_names(client: TestClient):
    content = make_pdf()
    step_2 = upload_files(client, [pdf_part("a.pdf", content), pdf_part("a.pdf", content)])

    assert len(set(read_values(step_2, "hash_filenames"))) == 2


def test_uploaded_file_names_are_html_escaped(client: TestClient):
    evil_name = "<img src=x onerror=alert(1)>&'x.pdf"
    step_2 = upload_files(
        client, [pdf_part(evil_name, make_pdf()), pdf_part("ok.pdf", make_pdf())]
    )

    assert "<img src=x" not in step_2
    assert evil_name in read_values(step_2, "original_filenames")


def test_batch_add_password_gives_a_download_per_file(client: TestClient):
    page = upload_and_process(
        client,
        [pdf_part("first.pdf", make_pdf()), pdf_part("second.pdf", make_pdf())],
        "add",
        PASSWORD,
    )

    links = read_download_links(page)
    assert len(links) == 2
    for link in links:
        downloaded = client.get(link)
        assert downloaded.status_code == 200
        reader = open_pdf(downloaded.content)
        assert reader.is_encrypted
        assert reader.decrypt(PASSWORD)
    disposition_names = {
        re.search(r'filename="([^"]+)"', client.get(link).headers["content-disposition"])[1]
        for link in links
    }
    assert disposition_names == {"first.pdf", "second.pdf"}


def test_batch_remove_reports_each_file_when_passwords_differ(client: TestClient):
    page = upload_and_process(
        client,
        [
            pdf_part("one.pdf", make_pdf(PASSWORD)),
            pdf_part("two.pdf", make_pdf(OTHER_PASSWORD)),
        ],
        "remove",
        PASSWORD,
    )

    links = read_download_links(page)
    assert len(links) == 1
    assert page.count("Incorrect password") == 1
    assert "Partially Completed" in page
    assert not open_pdf(client.get(links[0]).content).is_encrypted


def test_remove_passes_through_a_pdf_that_is_not_encrypted(client: TestClient):
    page = upload_and_process(client, [pdf_part("plain.pdf", make_pdf())], "remove", PASSWORD)

    links = read_download_links(page)
    assert len(links) == 1
    assert not open_pdf(client.get(links[0]).content).is_encrypted


def test_failed_batch_reports_failure_without_download_links(client: TestClient):
    page = upload_and_process(
        client, [pdf_part("locked.pdf", make_pdf(PASSWORD))], "remove", OTHER_PASSWORD
    )

    assert "Operation Failed" in page
    assert "Incorrect password" in page
    assert read_download_links(page) == []


def test_batch_with_mismatched_name_lists_is_rejected(client: TestClient):
    response = client.post(
        "/pdf/password/add/hx",
        data={
            "hash_filenames": ["a" * 64 + ".pdf", "b" * 64 + ".pdf"],
            "original_filenames": ["a.pdf"],
            "password": PASSWORD,
        },
    )

    assert "out of sync" in response.text
    assert read_download_links(response.text) == []


def test_batch_row_rejects_path_traversal_in_hash_filename(client: TestClient):
    response = client.post(
        "/pdf/password/add/hx",
        data={
            "hash_filenames": ["../main.py"],
            "original_filenames": ["evil.pdf"],
            "password": PASSWORD,
        },
    )

    assert response.status_code == 200
    assert "Invalid file reference" in response.text
    assert read_download_links(response.text) == []


def test_batch_row_reports_a_file_that_no_longer_exists(client: TestClient):
    response = client.post(
        "/pdf/password/add/hx",
        data={
            "hash_filenames": ["a" * 64 + ".pdf"],
            "original_filenames": ["gone.pdf"],
            "password": PASSWORD,
        },
    )

    assert response.status_code == 200
    assert "could not be found" in response.text


def test_batch_row_escapes_names_in_results(client: TestClient):
    response = client.post(
        "/pdf/password/add/hx",
        data={
            "hash_filenames": ["a" * 64 + ".pdf"],
            "original_filenames": ['"><script>alert(1)</script>.pdf'],
            "password": PASSWORD,
        },
    )

    assert "<script>" not in response.text
    assert "&lt;script&gt;" in response.text


def test_zip_download_contains_files_under_original_names(client: TestClient):
    page = upload_and_process(
        client,
        [pdf_part("first.pdf", make_pdf()), pdf_part("second.pdf", make_pdf())],
        "add",
        PASSWORD,
    )

    zip_links = read_zip_links(page)
    assert len(zip_links) == 1
    response = client.get(zip_links[0])
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        assert sorted(archive.namelist()) == ["first.pdf", "second.pdf"]
        assert open_pdf(archive.read("first.pdf")).is_encrypted


def test_zip_download_renames_files_with_identical_names(client: TestClient):
    page = upload_and_process(
        client,
        [pdf_part("a.pdf", make_pdf()), pdf_part("a.pdf", make_pdf())],
        "add",
        PASSWORD,
    )

    response = client.get(read_zip_links(page)[0])

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        assert sorted(archive.namelist()) == ["a (1).pdf", "a.pdf"]


def test_zip_link_is_hidden_when_only_one_file_succeeds(client: TestClient):
    page = upload_and_process(client, [pdf_part("solo.pdf", make_pdf())], "add", PASSWORD)

    assert len(read_download_links(page)) == 1
    assert read_zip_links(page) == []


def test_download_without_a_name_uses_the_stored_name(client: TestClient):
    page = upload_and_process(client, [pdf_part("solo.pdf", make_pdf())], "add", PASSWORD)
    stored_name = read_download_links(page)[0].split("?")[0].rsplit("/", 1)[1]

    response = client.get(f"/pdf/download/{stored_name}")

    assert response.status_code == 200
    assert stored_name in response.headers["content-disposition"]


def test_download_name_without_extension_gets_pdf_extension(client: TestClient):
    page = upload_and_process(client, [pdf_part("solo.pdf", make_pdf())], "add", PASSWORD)
    stored_name = read_download_links(page)[0].split("?")[0].rsplit("/", 1)[1]

    response = client.get(f"/pdf/download/{stored_name}", params={"name": "../report"})

    assert 'filename="report.pdf"' in response.headers["content-disposition"]


@pytest.mark.parametrize(
    "path",
    [
        "/pdf/download/not-a-hash.pdf",
        "/pdf/download/" + "a" * 64 + ".pdf",
        "/pdf/download/..%2Fmain.py",
    ],
)
def test_download_rejects_invalid_hash(client: TestClient, path: str):
    assert 400 <= client.get(path).status_code < 500


def test_download_returns_404_for_a_missing_output_file(client: TestClient):
    response = client.get("/pdf/download/" + "a" * 64 + "_locked.pdf")

    assert response.status_code == 404


def test_zip_download_rejects_invalid_hash(client: TestClient):
    response = client.get("/pdf/download/zip", params=[("files", "../main.py")])

    assert response.status_code == 400


def test_wrong_password_on_single_file_is_a_client_error(client: TestClient):
    uploaded = client.post(
        "/pdf/upload/", files={"file": ("lock.pdf", make_pdf(PASSWORD), PDF_TYPE)}
    ).json()

    response = client.post(
        "/pdf/password/remove/",
        json={"hash_filename": uploaded["hash_filename"], "password": OTHER_PASSWORD},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Incorrect password"


def test_json_endpoints_upload_and_lock_a_single_file(client: TestClient):
    uploaded = client.post(
        "/pdf/upload/", files={"file": ("doc.pdf", make_pdf(), PDF_TYPE)}
    )
    assert uploaded.status_code == 200
    assert uploaded.json()["original_filename"] == "doc.pdf"

    locked = client.post(
        "/pdf/password/add/",
        json={"hash_filename": uploaded.json()["hash_filename"], "password": PASSWORD},
    )
    assert locked.status_code == 200
    assert locked.json()["message"] == "Password added successfully"
    locked_download = client.get(locked.json()["download_link"])
    assert open_pdf(locked_download.content, PASSWORD).is_encrypted


def test_json_remove_endpoint_unlocks_an_uploaded_encrypted_file(client: TestClient):
    uploaded = client.post(
        "/pdf/upload/", files={"file": ("lock.pdf", make_pdf(PASSWORD), PDF_TYPE)}
    ).json()

    response = client.post(
        "/pdf/password/remove/",
        json={"hash_filename": uploaded["hash_filename"], "password": PASSWORD},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["message"] == "Password removed successfully"
    assert set(body) >= {"original_hash_filename", "unlocked_hash_filename", "download_link", "file_size"}
    assert not open_pdf(client.get(body["download_link"]).content).is_encrypted


def test_json_upload_rejects_non_pdf_files(client: TestClient):
    response = client.post(
        "/pdf/upload/", files={"file": ("notes.txt", b"hello", "text/plain")}
    )

    assert response.status_code == 400


def test_json_password_endpoints_return_404_for_unknown_file(client: TestClient):
    response = client.post(
        "/pdf/password/add/",
        json={"hash_filename": "a" * 64 + ".pdf", "password": PASSWORD},
    )

    assert response.status_code == 404


def test_json_remove_endpoint_unlocks_a_file_locked_by_the_add_endpoint(client: TestClient):
    uploaded = client.post(
        "/pdf/upload/", files={"file": ("doc.pdf", make_pdf(), PDF_TYPE)}
    )
    locked = client.post(
        "/pdf/password/add/",
        json={"hash_filename": uploaded.json()["hash_filename"], "password": PASSWORD},
    )

    unlocked = client.post(
        "/pdf/password/remove/",
        json={"hash_filename": locked.json()["locked_hash_filename"], "password": PASSWORD},
    )

    assert unlocked.status_code == 200
    unlocked_download = client.get(unlocked.json()["download_link"])
    assert not open_pdf(unlocked_download.content).is_encrypted
