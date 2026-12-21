from pypdf import PdfReader, PdfWriter

ENCRYPTION_ALGORITHM = "AES-256"


def copy_pages(reader: PdfReader) -> PdfWriter:
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    return writer


def write_pdf(writer: PdfWriter, output_path: str) -> None:
    with open(output_path, "wb") as output_file:
        writer.write(output_file)


def add_password_to_pdf(input_path: str, output_path: str, password: str) -> None:
    writer = copy_pages(PdfReader(input_path))
    writer.encrypt(
        user_password=password,
        owner_password=None,
        algorithm=ENCRYPTION_ALGORITHM,
    )
    write_pdf(writer, output_path)


def remove_password_from_pdf(input_path: str, output_path: str, password: str) -> None:
    reader = PdfReader(input_path)
    if reader.is_encrypted and not reader.decrypt(password):
        raise ValueError("Incorrect password")

    write_pdf(copy_pages(reader), output_path)
