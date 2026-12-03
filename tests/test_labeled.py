import pytest

from logguard.parser.labeled import load_labeled

LOG_FORMAT = '{ip} - - [01/Dec/2026:11:25:34 +0000] "{request}" {status} 10 "-" "agent"'
ROWS = [("1.1.1.1", "GET /a HTTP/1.1", 200), ("2.2.2.2", "GET /b?x=1 HTTP/1.1", 302)]


def write_log(path, rows=ROWS):
    lines = [LOG_FORMAT.format(ip=i, request=r, status=s) for i, r, s in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_join_by_position(tmp_path):
    write_log(tmp_path / "a.log")
    (tmp_path / "l.csv").write_text(
        "timestamp_utc,ip,method,path,status,label\n"
        "2026-12-01T11:25:34,1.1.1.1,GET,/a,200,normal\n"
        "2026-12-01T11:25:34,2.2.2.2,GET,/b?x=1,302,normal\n",
        encoding="utf-8",
    )
    merged = load_labeled(tmp_path / "a.log", tmp_path / "l.csv", "lab")
    assert merged["label"].tolist() == ["normal", "normal"]
    assert merged["consistent"].all()
    assert merged["source"].tolist() == ["lab", "lab"]


def test_join_by_line_ignores_label_order(tmp_path):
    write_log(tmp_path / "a.log")
    (tmp_path / "l.csv").write_text(
        "line,timestamp_utc,ip,method,path,status,label,source\n"
        "2,2026-12-01T11:25:34,2.2.2.2,GET,/b?x=1,302,anomalous,csic\n"
        "1,2026-12-01T11:25:34,1.1.1.1,GET,/a,200,normal,csic\n",
        encoding="utf-8",
    )
    merged = load_labeled(tmp_path / "a.log", tmp_path / "l.csv", "csic")
    assert merged["label"].tolist() == ["normal", "anomalous"]
    assert merged["consistent"].all()


def test_mismatch_is_flagged(tmp_path):
    write_log(tmp_path / "a.log")
    (tmp_path / "l.csv").write_text(
        "timestamp_utc,ip,method,path,status,label\n"
        "2026-12-01T11:25:34,1.1.1.1,GET,/a,200,normal\n"
        "2026-12-01T11:25:34,2.2.2.2,GET,/zzz,302,normal\n",
        encoding="utf-8",
    )
    merged = load_labeled(tmp_path / "a.log", tmp_path / "l.csv", "lab")
    assert merged["consistent"].tolist() == [True, False]


def test_row_count_mismatch_raises(tmp_path):
    write_log(tmp_path / "a.log")
    (tmp_path / "l.csv").write_text(
        "timestamp_utc,ip,method,path,status,label\n"
        "2026-12-01T11:25:34,1.1.1.1,GET,/a,200,normal\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_labeled(tmp_path / "a.log", tmp_path / "l.csv", "lab")
