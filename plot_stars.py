import json
import os

import matplotlib.pyplot as plt

import utils.database as udb


def has_findings(value):
    """Checks for non-empty findings in semgrep out"""
    try:
        findings = json.loads(value)
        return isinstance(findings, list) and len(findings) > 0
    except (TypeError, ValueError):
        return False


def main():
    """Plot statistics for repositories with Semgrep findings"""

    # output graph directory
    os.makedirs("repository_stats", exist_ok=True)

    # connect to results db
    conn = udb.db
    cursor = conn.cursor(dictionary=True)

    query = (
        "SELECT id, project_name, stars_count, semgrep_out"
        " FROM progress"
        " WHERE semgrep_out IS NOT NULL"
        " AND semgrep_out NOT IN ('', '[]')"
    )

    cursor.execute(query)
    rows = cursor.fetchall()
    cursor.close()

    # collect star counts
    stars = []
    for row in rows:
        # only count repos with semgrep findings
        if has_findings(row["semgrep_out"]):
            stars.append(row["stars_count"] or 0)

    print(f"Repositories with findings and star counts: {len(stars)}")

    # plot the star-count distribution
    _, ax = plt.subplots(figsize=(10, 6))
    ax.hist(stars, bins=30, edgecolor="black")
    ax.set_title("GitHub Star Count Distribution")
    ax.set_xlabel("Stars")
    ax.set_ylabel("Number of repositories")
    ax.grid(axis="y", alpha=0.3)

    plt.show()


if __name__ == "__main__":
    main()
