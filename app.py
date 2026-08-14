from flask import Flask, request, send_file, render_template_string
from pathlib import Path
import tempfile
import os

from pii_redactor import process_document

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>PII Redaction Tool</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            max-width: 700px;
            margin: 60px auto;
            padding: 20px;
        }

        h1 {
            margin-bottom: 10px;
        }

        .box {
            border: 1px solid #ddd;
            padding: 25px;
            border-radius: 10px;
        }

        input {
            margin: 15px 0;
        }

        button {
            padding: 10px 20px;
            cursor: pointer;
        }
    </style>
</head>

<body>

<h1>PII Redaction Tool</h1>

<p>
Upload a DOCX document and the application will detect and replace
personally identifiable information with fake alternatives.
</p>

<div class="box">

<form action="/redact" method="post" enctype="multipart/form-data">

    <input
        type="file"
        name="file"
        accept=".docx"
        required
    >

    <br>

    <button type="submit">
        Redact PII
    </button>

</form>

</div>

</body>
</html>
"""


@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML)


@app.route("/health", methods=["GET"])
def health():
    return {"status": "healthy"}


@app.route("/redact", methods=["POST"])
def redact():

    if "file" not in request.files:
        return {"error": "No file uploaded"}, 400

    uploaded_file = request.files["file"]

    if uploaded_file.filename == "":
        return {"error": "No file selected"}, 400

    if not uploaded_file.filename.lower().endswith(".docx"):
        return {"error": "Only DOCX files are supported"}, 400

    with tempfile.TemporaryDirectory() as temp_dir:

        temp_dir = Path(temp_dir)

        input_file = temp_dir / "input.docx"
        output_file = temp_dir / "redacted_output.docx"

        uploaded_file.save(input_file)

        process_document(
            input_file=input_file,
            output_file=output_file
        )

        return send_file(
            output_file,
            as_attachment=True,
            download_name="redacted_output.docx",
            mimetype=(
                "application/vnd.openxmlformats-officedocument."
                "wordprocessingml.document"
            )
        )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))

    app.run(
        host="0.0.0.0",
        port=port
    )