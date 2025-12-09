from pypdf import PdfReader, PdfWriter
import sys
from pathlib import Path


def add_password_to_pdf(input_path: str, output_path: str, password: str) -> None:
    """
    Add password protection to a PDF file.
    
    Args:
        input_path: Path to the input PDF file
        output_path: Path to save the password-protected PDF
        password: Password to protect the PDF with
    """
    try:
        # Read the PDF file
        reader = PdfReader(input_path)
        writer = PdfWriter()
        
        # Copy all pages from the reader to the writer
        for page in reader.pages:
            writer.add_page(page)
        
        # Add password protection
        writer.encrypt(user_password=password, owner_password=None, algorithm="AES-256")
        
        # Write the password-protected PDF to the output file
        with open(output_path, "wb") as output_file:
            writer.write(output_file)
        
        print(f"✅ Successfully added password protection to: {output_path}")
        
    except FileNotFoundError:
        print(f"❌ Error: File not found - {input_path}")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        sys.exit(1)


def remove_password_from_pdf(input_path: str, output_path: str, password: str) -> None:
    """
    Remove password protection from a PDF file.
    
    Args:
        input_path: Path to the password-protected PDF file
        output_path: Path to save the unlocked PDF
        password: Password to decrypt the PDF
    """
    try:
        # Read the password-protected PDF file
        reader = PdfReader(input_path)
        
        # Check if the PDF is encrypted
        if reader.is_encrypted:
            # Decrypt the PDF with the provided password
            if not reader.decrypt(password):
                print(f"❌ Error: Incorrect password for {input_path}")
                sys.exit(1)
        else:
            print(f"⚠️  Warning: The PDF '{input_path}' is not password-protected")
        
        # Create a writer and copy all pages
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        
        # Write the unlocked PDF to the output file (without encryption)
        with open(output_path, "wb") as output_file:
            writer.write(output_file)
        
        print(f"✅ Successfully removed password protection from: {output_path}")
        
    except FileNotFoundError:
        print(f"❌ Error: File not found - {input_path}")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Error: {str(e)}")
        sys.exit(1)
