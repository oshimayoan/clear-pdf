# ClearPDF 📄🔒 (Open Source)

ClearPDF is a sleek, modern web application designed for securing and unlocking PDF documents. Built with a high-performance FastAPI back-end and a seamless HTMX front-end, it offers military-grade protection with a premium user experience.

## ✨ Features

- **Add Password**: Encrypt any PDF with a secure password.
- **Remove Password**: Remove protection from PDF files (requires current password).
- **Privacy First**: All files are processed locally on the server.

## 🚀 Getting Started

### Prerequisites

- Python 3.11 or higher
- A virtual environment (recommended)

### Installation

1. **Clone the repository** (or navigate to the project folder):

   ```bash
   cd clear-pdf
   ```

2. **Set up a virtual environment**:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

### Running with Docker

1. **Build the Docker image**:

   ```bash
   docker build -t clear-pdf .
   ```

2. **Run the container**:
   ```bash
   docker run -p 8000:8000 clear-pdf
   ```

### Running Locally

1. **Start the FastAPI server**:

   ```bash
   uvicorn main:app --reload --host 0.0.0.0 --port 8000
   ```

2. **Access the UI**:
   Open your browser and navigate to:
   [http://localhost:8000](http://localhost:8000)

## 🛠️ Technology Stack

- **Back-end**: FastAPI (Python)
- **Front-end**: HTMX, Tailwind CSS, Semantic HTML5
- **PDF Processing**: `pypdf`, `cryptography`
- **Styling**: Tailwind CSS with Google Fonts (Inter)

## 📁 Project Structure

- `main.py`: Core FastAPI application and HTMX endpoints.
- `protect.py`: Logic for PDF encryption and decryption.
- `web/`: Frontend assets.
- `uploads/`: Temporary storage for processed PDF files.

## 📄 License

This project is **open-source** and available under the [MIT License](LICENSE). Feel free to use, modify, and distribute it!

---
