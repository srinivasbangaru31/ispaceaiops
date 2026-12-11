def analyze_vm_cpu(metrics: dict):
    data_points = metrics.get("data_points", [])

    if not data_points:
        return {
            "status": "insufficient_data",
            "finding": "No CPU metric data was returned.",
            "possible_causes": [],
            "recommendation": (
                "Verify metric availability, resource ID, "
                "permissions and selected time range."
            )
        }

    valid_values = [
        point["average"]
        for point in data_points
        if point.get("average") is not None
    ]

    if not valid_values:
        return {
            "status": "insufficient_data",
            "finding": "CPU average values are unavailable.",
            "possible_causes": [],
            "recommendation": "Check Azure Monitor metric availability."
        }

    average_cpu = sum(valid_values) / len(valid_values)
    maximum_cpu = max(valid_values)

    if maximum_cpu >= 90:
        status = "critical"
        finding = "CPU reached or exceeded 90% in at least one sample."
    elif maximum_cpu >= 75:
        status = "warning"
        finding = "CPU reached or exceeded 75% in at least one sample."
    else:
        status = "normal"
        finding = "No CPU sample reached the 75% warning threshold."

    return {
        "status": status,
        "finding": finding,
        "average_cpu_percent": round(average_cpu, 2),
        "maximum_cpu_percent": round(maximum_cpu, 2),
        "sample_count": len(valid_values),
        "evidence": data_points,
        "recommendation": (
            "Correlate CPU spikes with Activity Logs, "
            "application workload and other VM metrics "
            "before confirming root cause."
        )
    }
