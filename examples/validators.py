import re

# Vulnerable: overlapping alternation under repetition (w overlaps d)
USER_TAG_RE = re.compile(r"^(\w|\d)+$")

# Vulnerable: nested quantifier in markdown emphasis parser
BOLD_RE = re.compile(r"^\*\*([^*]+)+\*\*$")

# Safe: bounded ISO-8601 date
SAFE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
