from datetime import datetime, timezone

from logguard.parser import parse_line, read_log


def make_line(request, status=200, size="10", when="01/Dec/2026:11:25:34 +0000"):
    return f'1.2.3.4 - - [{when}] "{request}" {status} {size} "-" "test-agent"'


def test_parse_line_fields():
    line = (
        '172.18.0.1 - - [01/Dec/2026:11:25:34 +0000] "POST /login.php HTTP/1.1" 302 0 '
        '"http://localhost:8080/login.php" "Mozilla/5.0 (Windows NT 10.0)"'
    )
    record = parse_line(line)
    assert record is not None
    assert record.ip == "172.18.0.1"
    assert record.method == "POST"
    assert record.url == "/login.php"
    assert record.protocol == "HTTP/1.1"
    assert record.status == 302
    assert record.size == 0
    assert record.referer == "http://localhost:8080/login.php"
    assert record.user_agent == "Mozilla/5.0 (Windows NT 10.0)"
    assert record.timestamp == datetime(2026, 12, 1, 11, 25, 34, tzinfo=timezone.utc)


def test_timestamp_is_converted_to_utc():
    record = parse_line(make_line("GET / HTTP/1.1", when="01/Dec/2026:18:00:00 +0700"))
    assert record is not None
    assert record.timestamp == datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)


def test_query_string_is_kept_in_url():
    record = parse_line(make_line("GET /sqli/?id=1&Submit=Submit HTTP/1.1"))
    assert record is not None
    assert record.url == "/sqli/?id=1&Submit=Submit"


def test_nginx_hex_escapes_are_decoded():
    record = parse_line(make_line(r"GET /a?q=\x22x\x22 HTTP/1.1"))
    assert record is not None
    assert record.url == '/a?q="x"'


def test_utf8_hex_escapes_are_decoded():
    record = parse_line(make_line(r"GET /ni\xC3\xB1o HTTP/1.1"))
    assert record is not None
    assert record.url == "/niño"


def test_dash_size_becomes_zero():
    record = parse_line(make_line("GET / HTTP/1.1", size="-"))
    assert record is not None
    assert record.size == 0


def test_malformed_request_field_keeps_the_record():
    record = parse_line(make_line("-", status=400))
    assert record is not None
    assert record.method is None
    assert record.url is None
    assert record.status == 400


def test_garbage_line_returns_none():
    assert parse_line("bukan baris log") is None


def test_read_log_numbers_lines_and_reports_bad_ones(tmp_path):
    path = tmp_path / "access.log"
    lines = [make_line("GET /a HTTP/1.1"), "bukan log", make_line("GET /b HTTP/1.1")]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    frame, bad_lines = read_log(path)
    assert frame["line"].tolist() == [1, 3]
    assert frame["url"].tolist() == ["/a", "/b"]
    assert bad_lines == [2]
    assert frame["timestamp"].dt.tz is not None
