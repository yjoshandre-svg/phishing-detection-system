import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.preprocessing import clean_text, extract_urls


def test_clean_text_handles_empty_and_none():
    assert clean_text(None) == ""
    assert clean_text("") == ""
    assert clean_text(123) == ""


def test_clean_text_replaces_urls_emails_numbers():
    t = clean_text("Visit http://evil.example.com/login now! Mail me: a.b@c.org call +1 (555) 123-4567 or win $500")
    assert "http" not in t and "evil" not in t and "@" not in t
    assert "urltoken" in t and "emailtoken" in t and "moneytoken" in t


def test_clean_text_strips_html_and_lowercases():
    assert clean_text("<b>HELLO</b> &amp; World") == "hello world"


def test_clean_text_truncates_very_long_input():
    assert len(clean_text("word " * 100000)) <= 5000


def test_extract_urls_finds_schemed_www_and_bare_shorteners():
    urls = extract_urls("see http://a.com/x, www.b.org/y and bit.ly/abc123. Also https://c.net/z?q=1!")
    assert "http://a.com/x" in urls and "www.b.org/y" in urls and "bit.ly/abc123" in urls and "https://c.net/z?q=1" in urls


def test_extract_urls_none():
    assert extract_urls("") == [] and extract_urls("no links here") == []
