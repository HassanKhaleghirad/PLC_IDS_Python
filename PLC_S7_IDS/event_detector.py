import statistics
from collections import Counter


def detect_events(requests, config):

    events = []

    baseline = config["baseline"]
    policy = config["policy"]

    for req in requests:

        common = {
            "timestamp": req["timestamp"],
            "src_ip": req["src_ip"],
            "dst_ip": req["dst_ip"],
            "function": req["function"]
        }

        # Unexpected source

        if req["src_ip"] != config["reader_ip"]:

            events.append({
                **common,
                "severity": "HIGH",
                "rule": "UNAUTHORIZED_SOURCE"
            })

        # Unexpected destination

        if req["dst_ip"] != config["plc_ip"]:

            events.append({
                **common,
                "severity": "HIGH",
                "rule": "UNAUTHORIZED_DESTINATION"
            })

        # Write detection

        if req["function"] == "WRITE":

            severity = (
                "HIGH" if not policy["allow_write"]
                else "INFO"
            )

            events.append({
                **common,
                "severity": severity,
                "rule": "WRITE_REQUEST"
            })

        # Memory access inspection

        for item in req["items"]:

            if item["area"] not in policy["allowed_areas"]:

                events.append({
                    **common,
                    "severity": "HIGH",
                    "rule": "UNAUTHORIZED_MEMORY_AREA",
                    "item": item
                })

            if (
                item["db"] is not None
                and item["db"] not in policy["allowed_db"]
            ):

                events.append({
                    **common,
                    "severity": "HIGH",
                    "rule": "UNAUTHORIZED_DB_ACCESS",
                    "item": item
                })

    # Timing analysis

    timestamps = [
        r["timestamp"] for r in requests
    ]

    timestamps.sort()

    if len(timestamps) > 1:

        intervals = [
            timestamps[i] - timestamps[i - 1]
            for i in range(1, len(timestamps))
        ]

        for i, interval in enumerate(intervals):

            if interval > baseline["critical_interval"]:

                severity = "HIGH"
                rule = "CRITICAL_DELAY"

            elif interval > baseline["warning_interval"]:

                severity = "MEDIUM"
                rule = "WARNING_DELAY"

            elif interval < baseline["fast_interval"]:

                severity = "HIGH"
                rule = "REQUEST_FLOOD"

            else:
                continue

            events.append({
                "timestamp": timestamps[i],
                "interval": interval,
                "severity": severity,
                "rule": rule
            })

    return events