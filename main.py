from pathlib import Path
import hashlib
from datetime import datetime

from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel

from protect import add_password_to_pdf, remove_password_from_pdf

app = FastAPI()

# Create uploads directory if it doesn't exist
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)


@app.get("/")
def read_root():
    return {"Hello": "World"}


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
            detail=f"File '{request.hash_filename}' not found"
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
            detail=f"File '{request.hash_filename}' not found"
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
