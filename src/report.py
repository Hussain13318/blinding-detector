import base64
from io import BytesIO
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
from jinja2 import Environment, select_autoescape


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{{ name }} - Forensic timeline</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #222; }
    h1, h2 { color: #17365d; }
    .risk { font-weight: bold; }
    table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }
    th, td { border: 1px solid #bbb; padding: .5rem; text-align: left; vertical-align: top; }
    th { background: #eaf0f6; }
    img { max-width: 100%; height: auto; }
    .note { margin-top: 2rem; color: #555; }
  </style>
</head>
<body>
  <h1>{{ name }}</h1>
  <p><strong>File:</strong> {{ filename }}</p>
  <section>
    <h2>Summary</h2>
    {% if chains %}
    <p>Highest risk level: <span class="risk">{{ highest }}</span></p>
    <p>Number of chains: {{ chains|length }}</p>
    {% else %}
    <p>No tampering evidence found</p>
    <p>Highest risk level: None</p>
    <p>Number of chains: 0</p>
    {% endif %}
    <p>Technique: T1562.001 - Impair Defenses: Disable or Modify Tools</p>
  </section>
  <section>
    <h2>Event activity</h2>
    <img alt="Events per minute timeline" src="data:image/png;base64,{{ chart }}">
  </section>
  {% for chain in chains %}
  <section>
    <h2>{{ chain.id }} — <span class="risk">{{ chain.level }}</span> (score {{ chain.score }}/10)</h2>
    <p>{{ chain.summary }}</p>
    <p>Technique: {{ chain.technique }}; start: {{ chain.start }}; end: {{ chain.end }}</p>
    <h3>Timeline</h3>
    <table>
      <thead><tr><th>Time (UTC)</th><th>Type</th><th>Detail</th></tr></thead>
      <tbody>
      {% for item in chain.evidence %}
        <tr><td>{{ item.time }}</td><td>{{ item.type }}</td><td>{{ item.detail }}</td></tr>
      {% endfor %}
      </tbody>
    </table>
  </section>
  {% endfor %}
  <section>
    <h2>Recommended actions</h2>
    <ul>
      <li>Enable the Microsoft vulnerable driver blocklist.</li>
      <li>Check that the security agent runs and reports.</li>
      <li>Preserve the logs before they are overwritten.</li>
    </ul>
  </section>
  <p class="note">Offline analysis of exported logs; lab data.</p>
</body>
</html>
"""


def _chart(features, chains):
    figure, axis = plt.subplots(figsize=(12, 4))
    if not features.empty:
        event_columns = [
            column
            for column in ("sysmon", "system", "security", "defender", "codeintegrity")
            if column in features.columns
        ]
        event_counts = features[event_columns].sum(axis=1)
        axis.plot(features["window_start"], event_counts, color="#264a73", linewidth=1)
        for chain in chains:
            for item in chain["evidence"]:
                if item["type"] == "silence":
                    axis.axvspan(
                        item["period_start"],
                        item["period_end"],
                        color="red",
                        alpha=0.16,
                    )
            axis.axvline(chain["start"], color="#9b2226", linestyle="--", alpha=0.75)
    axis.set_title("Events per minute and monitoring silence")
    axis.set_xlabel("Time (UTC)")
    axis.set_ylabel("Events")
    figure.autofmt_xdate()
    figure.tight_layout()
    buffer = BytesIO()
    figure.savefig(buffer, format="png", dpi=120)
    plt.close(figure)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def make_report(name, df, features, chains, out_path):
    """Write a self-contained HTML timeline report."""
    del df
    rank = {"LOW": 0, "MEDIUM": 1, "MEDIUM-HIGH": 2, "HIGH": 3}
    highest = max(
        (chain["level"] for chain in chains),
        key=lambda level: rank.get(level, -1),
        default="None",
    )
    context = {
        "name": name,
        "filename": name,
        "chains": chains,
        "highest": highest,
        "chart": _chart(features, chains),
    }
    environment = Environment(autoescape=select_autoescape(["html", "xml"]))
    rendered = environment.from_string(TEMPLATE).render(**context)
    html = "\n".join(line.rstrip() for line in rendered.splitlines()) + "\n"
    output = Path(out_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html, encoding="utf-8")
    return output
