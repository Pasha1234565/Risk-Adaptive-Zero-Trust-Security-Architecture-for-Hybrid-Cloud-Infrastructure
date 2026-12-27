"""The map, score bands and drill-downs must agree on the viewer's scope."""
from datetime import datetime, timedelta, timezone

from app import database
from conftest import ADMIN, login


def test_route_percentiles_latest_and_full_histogram(make_client):
    browser = make_client()
    assert login(browser, *ADMIN).status_code == 200
    now = datetime.now(timezone.utc)
    # Leave the resource unset to exercise the fallback for unassigned events.
    # Insert newest first to ensure that drill-downs do not just use MAX(id).
    with database.get_db() as conn:
        def insert(minutes, latency):
            stamp = (now - timedelta(minutes=minutes)).isoformat(timespec="seconds")
            return conn.execute(
                """INSERT INTO events (ts, decision, risk_score, latency_ms, scenario)
                   VALUES (?, 'ALLOW', 15, ?, 'route_test')""",
                (stamp, latency),
            ).lastrowid

        latest = insert(1, 1)
        for latency in range(2, 1002):
            insert(2, latency)
        insert(1500, 9999)
    try:
        data = browser.get("/api/dashboard").json()
        route = next(row for row in data["flows"] if row["zone"] == "unknown")
        assert route == {
            "zone": "unknown", "decision": "ALLOW", "count": 1001,
            "avg_risk": 15, "p95_ms": 951, "latest_id": latest,
        }
        for series in ("risk_bins", "flows", "decisions"):
            assert sum(row["count"] for row in data[series]) == data["stats"]["events_24h"]
    finally:
        with database.get_db() as conn:
            conn.execute("DELETE FROM events WHERE scenario = 'route_test'")
