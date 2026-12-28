"""Creates SYNTHETIC documents for the lab site (unseen.test) with fake metadata, used for the exiftool demo."""
from pathlib import Path
from docx import Document

out = Path(__file__).resolve().parent.parent / "lab" / "site" / "docs"
out.mkdir(parents=True, exist_ok=True)
d = Document()
d.add_heading("Unseen Lab Org - Staff Handbook (SYNTHETIC)", 0)
d.add_paragraph("This is a synthetic document for the UNSEEN lab. No real data.")
d.core_properties.author = "Jane Doe"
d.core_properties.last_modified_by = "IT Admin Mock"
d.core_properties.title = "Staff Handbook"
d.core_properties.comments = "Template v2 - internal share \\\\fs01\\hr"
d.save(out / "staff-handbook.docx")
print("written", out / "staff-handbook.docx")
