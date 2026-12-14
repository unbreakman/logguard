from logguard.detectors.pipeline import analyze_log_text


def _line(ip, second, url, method="GET", status=200):
    return (
        f'{ip} - - [01/Nov/2026:10:00:{second:02d} +0000] "{method} {url} HTTP/1.1" '
        f'{status} 512 "-" "Mozilla/5.0"'
    )


def test_empty_text():
    result = analyze_log_text("")
    assert (result.n_lines, result.n_skipped, result.alerts) == (0, 0, [])


def test_normal_traffic_has_no_alerts():
    text = "\n".join(
        [
            _line("10.0.0.1", 1, "/index.php"),
            _line("10.0.0.1", 5, "/vulnerabilities/xss_r?name=Joko"),
            _line("10.0.0.2", 7, "/about.php"),
        ]
    )
    result = analyze_log_text(text)
    assert result.n_lines == 3
    assert result.alerts == []


def test_content_attacks_are_detected():
    text = "\n".join(
        [
            _line("10.0.0.9", 1, "/item.php?id=1%27%20OR%201=1--"),
            _line("10.0.0.9", 2, "/search.php?q=%3Cscript%3Ealert(1)%3C/script%3E"),
            _line("10.0.0.9", 3, "/download.php?f=../../etc/passwd"),
            _line("10.0.0.9", 4, "/config.php.bak"),
        ]
    )
    kinds = {alert.kind for alert in analyze_log_text(text).alerts}
    assert {"sqli", "xss", "traversal", "scan"} <= kinds


def test_bruteforce_gives_one_alert_per_burst():
    lines = [_line("203.0.113.7", s, "/login.php", method="POST") for s in range(1, 21)]
    lines.append(_line("10.0.0.1", 3, "/index.php"))
    result = analyze_log_text("\n".join(lines))
    brute = [a for a in result.alerts if a.kind == "bruteforce"]
    assert len(brute) == 1
    assert brute[0].ip == "203.0.113.7"
    assert "percobaan login" in brute[0].reason


def test_bad_lines_are_counted_and_input_order_does_not_matter():
    text = "\n".join(
        [
            "ini bukan log",
            _line("10.0.0.1", 9, "/b.php"),
            "",
            _line("10.0.0.1", 2, "/a.php"),
            '10.0.0.1 - - [01/Nov/2026:10:00:03 +0000] "-" 400 0 "-" "-"',
        ]
    )
    result = analyze_log_text(text)
    assert result.n_lines == 2
    assert result.n_skipped == 2


def test_alerts_are_sorted_by_time():
    text = "\n".join(
        [
            _line("10.0.0.9", 30, "/x.php?id=1%27%20OR%201=1--"),
            _line("10.0.0.9", 10, "/y.php.bak"),
        ]
    )
    times = [a.timestamp for a in analyze_log_text(text).alerts]
    assert times == sorted(times)
