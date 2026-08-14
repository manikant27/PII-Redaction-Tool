"""
pii_redactor.py
Regex + context based PII redactor for DOCX files.

No spaCy or other NLP model is required.

Supported PII:
    PERSON
    EMAIL
    PHONE
    COMPANY
    ADDRESS
    DOB
    SSN
    CREDIT_CARD
    IP_ADDRESS

Run:
    python pii_redactor.py
"""

from pathlib import Path
import re
from collections import OrderedDict
from faker import Faker
from docx import Document


INPUT_FILE = Path("input/Red Herring Prospectus.docx")
OUTPUT_FILE = Path("output/redacted_output.docx")

fake = Faker("en_IN")


# ---------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    re.IGNORECASE,
)

PHONE_PATTERN = re.compile(
    r"(?<!\d)"
    r"(?:\+91[\s.-]*)?"
    r"(?:[6-9]\d{9}|"
    r"[0-9]{2,5}[\s.-][0-9]{5,8}|"
    r"[0-9]{3,5}[\s.-][0-9]{3,5}[\s.-][0-9]{3,5})"
    r"(?!\d)"
)

SSN_PATTERN = re.compile(
    r"\b\d{3}-\d{2}-\d{4}\b"
)

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

CREDIT_CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)

DATE_PATTERN = re.compile(
    r"\b(?:"
    r"\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|"
    r"\d{1,2}[ -](?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"[a-z]*[ ,-]+\d{2,4}|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"[a-z]*[ ,-]+\d{1,2}[, -]+\d{2,4}"
    r")\b",
    re.IGNORECASE,
)


# Company names are intentionally conservative.  We do NOT label every
# capitalized phrase as a company.
COMPANY_SUFFIX_PATTERN = re.compile(
    r"\b[A-Z][A-Za-z0-9&.,'()/-]*(?:\s+[A-Z][A-Za-z0-9&.,'()/-]*){0,12}"
    r"\s+(?:Limited|Ltd\.?|Private Limited|Pvt\.?\s*Ltd\.?|"
    r"Corporation|Corp\.?|Incorporated|Inc\.?|LLP|LLC|"
    r"Industries|Holdings|Technologies|Solutions|Services|"
    r"Enterprises|Company|Co\.?|Bank|Finance|Finserv|"
    r"Capital|Securities|Trust|Foundation|Fund|Exchange)\b"
)

# Common Indian/English street/address indicators.
STREET_PATTERN = re.compile(
    r"\b\d{1,6}[A-Za-z]?(?:[-/]\d{1,6})?"
    r"(?:,\s*|\s+)"
    r"(?:[A-Za-z0-9#.'()/-]+\s+){1,8}"
    r"(?:Road|Rd\.?|Street|St\.?|Lane|Ln\.?|Avenue|Ave\.?|"
    r"Marg|Nagar|Colony|Sector|Block|Chowk|Drive|Dr\.?|"
    r"Park|Building|Tower|Floor|Estate|Industrial Area|"
    r"Vihar|Enclave|Layout|Cross|Main Road)\b"
    r"(?:[^;\n]{0,100})",
    re.IGNORECASE,
)

ADDRESS_LABEL_PATTERN = re.compile(
    r"\b(?:Registered\s+Office|Corporate\s+Office|"
    r"Registered\s+Address|Corporate\s+Address|"
    r"Residential\s+Address|Permanent\s+Address|"
    r"Correspondence\s+Address|Mailing\s+Address|"
    r"Office\s+Address|Address)\s*"
    r"(?::|-)\s*"
    r"([^;\n]{5,250})",
    re.IGNORECASE,
)


# Person detection is contextual, not a general-purpose NER.
PERSON_TITLE_PATTERN = re.compile(
    r"\b(?:Mr\.?|Mrs\.?|Ms\.?|Miss|Dr\.?|Prof\.?)\s+"
    r"([A-Z][a-zA-Z'’-]{1,30}"
    r"(?:\s+[A-Z][a-zA-Z'’-]{1,30}){1,3})"
)

PERSON_ROLE_PATTERN = re.compile(
    r"\b(?:Contact\s+Person|Promoter|Director|Chairman|Chairperson|"
    r"Managing\s+Director|Whole[- ]time\s+Director|"
    r"Independent\s+Director|Chief\s+Executive\s+Officer|CEO|"
    r"Chief\s+Financial\s+Officer|CFO|"
    r"Company\s+Secretary|Secretary|Manager|Partner|Trustee|"
    r"Authorised\s+Signatory|Authorized\s+Signatory)\s*"
    r"(?::|-|is|are)?\s*"
    r"([A-Z][a-zA-Z'’-]{1,30}"
    r"(?:\s+[A-Z][a-zA-Z'’-]{1,30}){1,3})"
)

PERSON_LABEL_PATTERN = re.compile(
    r"\b(?:Name|Full\s+Name|Applicant\s+Name|"
    r"Contact\s+Name|Father's\s+Name|Mother's\s+Name|"
    r"Nominee\s+Name)\s*"
    r"(?::|-)\s*"
    r"([A-Z][a-zA-Z'’-]{1,30}"
    r"(?:\s+[A-Z][a-zA-Z'’-]{1,30}){1,3})"
)


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def valid_ip(value):
    try:
        parts = value.split(".")
        return len(parts) == 4 and all(0 <= int(x) <= 255 for x in parts)
    except ValueError:
        return False


def luhn_valid(value):
    digits = re.sub(r"\D", "", value)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    parity = len(digits) % 2

    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n

    return total % 10 == 0


def add_match(matches, match, entity_type, text=None):
    if not match:
        return

    start = match.start()
    end = match.end()
    value = text if text is not None else match.group(0)

    if not value or start >= end:
        return

    matches.append({
        "text": value,
        "type": entity_type,
        "start": start,
        "end": end,
    })


def nearby_context(text, start, end, window=100):
    left = max(0, start - window)
    right = min(len(text), end + window)
    return text[left:right].lower()


# ---------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------

def detect_regex_pii(text):
    matches = []

    # Email
    for m in EMAIL_PATTERN.finditer(text):
        add_match(matches, m, "EMAIL")

    # Phone
    for m in PHONE_PATTERN.finditer(text):
        value = m.group(0).strip()

        # Avoid interpreting ordinary years/numbers as phone numbers.
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 10:
            add_match(matches, m, "PHONE")

    # SSN
    for m in SSN_PATTERN.finditer(text):
        add_match(matches, m, "SSN")

    # Credit card
    for m in CREDIT_CARD_PATTERN.finditer(text):
        value = m.group(0)
        if luhn_valid(value):
            add_match(matches, m, "CREDIT_CARD")

    # IP address
    for m in IP_PATTERN.finditer(text):
        if valid_ip(m.group(0)):
            add_match(matches, m, "IP_ADDRESS")

    # Dates only become DOB when the surrounding text clearly indicates
    # date of birth.
    dob_words = (
        "date of birth",
        "dob",
        "birth date",
        "birthdate",
        "born on",
        "date-of-birth",
    )

    for m in DATE_PATTERN.finditer(text):
        context = nearby_context(text, m.start(), m.end(), 80)
        if any(word in context for word in dob_words):
            add_match(matches, m, "DOB")

    return matches


def detect_addresses(text):
    matches = []

    for m in ADDRESS_LABEL_PATTERN.finditer(text):
        # The label itself should not be redacted; only the value.
        value_start = m.start(1)
        value_end = m.end(1)

        # Trim punctuation/whitespace.
        raw = m.group(1)
        leading = len(raw) - len(raw.lstrip(" ,.-"))
        trailing = len(raw) - len(raw.rstrip(" ,.-"))

        value_start += leading
        value_end -= trailing

        if value_end > value_start:
            matches.append({
                "text": text[value_start:value_end],
                "type": "ADDRESS",
                "start": value_start,
                "end": value_end,
            })

    for m in STREET_PATTERN.finditer(text):
        value = m.group(0).strip()

        # Require either a street keyword or multiple address components.
        if re.search(
            r"\b(Road|Rd|Street|St|Lane|Ln|Avenue|Ave|Marg|Nagar|"
            r"Colony|Sector|Block|Chowk|Drive|Park|Building|Tower|"
            r"Estate|Vihar|Enclave|Layout)\b",
            value,
            re.IGNORECASE,
        ):
            add_match(matches, m, "ADDRESS")

    return matches


def detect_people(text):
    matches = []

    for pattern in (
        PERSON_TITLE_PATTERN,
        PERSON_ROLE_PATTERN,
        PERSON_LABEL_PATTERN,
    ):
        for m in pattern.finditer(text):
            # Pattern captures only the actual name, not "Mr." / role label.
            value = m.group(1).strip()
            start = m.start(1)
            end = m.end(1)

            # Reject obvious non-names.
            words = value.split()
            if not (2 <= len(words) <= 4):
                continue

            if all(
                word.lower()
                in {
                    "the", "and", "of", "for", "with", "company",
                    "limited", "private", "india", "international",
                }
                for word in words
            ):
                continue

            matches.append({
                "text": value,
                "type": "PERSON",
                "start": start,
                "end": end,
            })

    return matches


def detect_companies(text):
    matches = []

    for m in COMPANY_SUFFIX_PATTERN.finditer(text):
        value = m.group(0).strip()

        # Avoid very long accidental matches.
        if len(value) > 180:
            continue

        # A company name should contain a legal/business suffix.
        if re.search(
            r"\b(Limited|Ltd|Private Limited|Pvt|Corporation|Corp|"
            r"Incorporated|Inc|LLP|LLC|Industries|Holdings|"
            r"Technologies|Solutions|Services|Enterprises|Company|"
            r"Bank|Finance|Finserv|Capital|Securities|Trust|"
            r"Foundation|Fund|Exchange)\b",
            value,
            re.IGNORECASE,
        ):
            add_match(matches, m, "COMPANY")

    return matches


# Higher number = stronger PII evidence.
PRIORITY = {
    "EMAIL": 100,
    "PHONE": 98,
    "SSN": 98,
    "CREDIT_CARD": 98,
    "IP_ADDRESS": 98,
    "DOB": 95,
    "ADDRESS": 90,
    "PERSON": 80,
    "COMPANY": 70,
}


def remove_overlaps(matches):
    """Keep the strongest non-overlapping detection."""
    cleaned = []

    for m in matches:
        m = dict(m)
        m["type"] = m["type"].upper()
        cleaned.append(m)

    # Strongest evidence first, then longest span.
    cleaned.sort(
        key=lambda x: (
            -PRIORITY.get(x["type"], 0),
            -(x["end"] - x["start"]),
            x["start"],
        )
    )

    selected = []

    for candidate in cleaned:
        overlaps = False

        for existing in selected:
            if (
                candidate["start"] < existing["end"]
                and candidate["end"] > existing["start"]
            ):
                overlaps = True
                break

        if not overlaps:
            selected.append(candidate)

    selected.sort(key=lambda x: (x["start"], x["end"]))

    return selected


def detect_pii(text):
    """Return detected PII as a list of dictionaries."""
    if not text:
        return []

    matches = []
    matches.extend(detect_regex_pii(text))
    matches.extend(detect_addresses(text))
    matches.extend(detect_people(text))
    matches.extend(detect_companies(text))

    return remove_overlaps(matches)


# ---------------------------------------------------------------------
# Fake-value generation
# ---------------------------------------------------------------------

def fake_value(entity_type, original):
    if entity_type == "EMAIL":
        return fake.email()

    if entity_type == "PHONE":
        return "+91 " + fake.numerify("##########")

    if entity_type == "SSN":
        return fake.numerify("###-##-####")

    if entity_type == "CREDIT_CARD":
        return fake.credit_card_number()

    if entity_type == "IP_ADDRESS":
        return fake.ipv4()

    if entity_type == "DOB":
        return fake.date_of_birth().strftime("%d/%m/%Y")

    if entity_type == "ADDRESS":
        return fake.address().replace("\n", ", ")

    if entity_type == "PERSON":
        return fake.name()

    if entity_type == "COMPANY":
        return fake.company()

    return "[REDACTED]"


def make_replacement_map(matches):
    """Give repeated original PII the same fake replacement."""
    replacements = OrderedDict()

    for entity in matches:
        key = (entity["type"], entity["text"])

        if key not in replacements:
            replacements[key] = fake_value(
                entity["type"],
                entity["text"],
            )

    return replacements


def redact_text(text):
    """Detect and replace PII in a text string."""
    matches = detect_pii(text)

    if not matches:
        return text

    replacements = make_replacement_map(matches)

    # Replace from right to left so offsets remain valid.
    for entity in sorted(
        matches,
        key=lambda x: x["start"],
        reverse=True,
    ):
        key = (entity["type"], entity["text"])
        replacement = replacements[key]

        text = (
            text[:entity["start"]]
            + replacement
            + text[entity["end"]:]
        )

    return text


# ---------------------------------------------------------------------
# DOCX processing
# ---------------------------------------------------------------------

def redact_paragraph(paragraph):
    original = paragraph.text

    if not original.strip():
        return

    redacted = redact_text(original)

    if redacted != original:
        # This preserves paragraph-level formatting but may simplify
        # run-level formatting inside a paragraph that contains PII.
        paragraph.text = redacted


def process_document(input_file=INPUT_FILE, output_file=OUTPUT_FILE):
    input_file = Path(input_file)
    output_file = Path(output_file)

    if not input_file.exists():
        raise FileNotFoundError(
            f"Input document not found: {input_file}"
        )

    output_file.parent.mkdir(parents=True, exist_ok=True)

    doc = Document(str(input_file))

    # Main paragraphs
    for paragraph in doc.paragraphs:
        redact_paragraph(paragraph)

    # Tables
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    redact_paragraph(paragraph)

    # Headers and footers
    for section in doc.sections:
        for paragraph in section.header.paragraphs:
            redact_paragraph(paragraph)

        for table in section.header.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        redact_paragraph(paragraph)

        for paragraph in section.footer.paragraphs:
            redact_paragraph(paragraph)

        for table in section.footer.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        redact_paragraph(paragraph)

    doc.save(str(output_file))

    return output_file


def main():
    print("Starting PII redaction...")
    print(f"Input : {INPUT_FILE}")
    print(f"Output: {OUTPUT_FILE}")

    output = process_document()

    print("\nRedaction completed successfully.")
    print(f"Saved: {output}")


if __name__ == "__main__":
    main()
