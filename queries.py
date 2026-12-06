import ast
import os
import re
from sys import argv
from collections import Counter

import psycopg

conn = psycopg.connect(
    host="localhost", port=5432, dbname="MoreFixes", user="postgres", password="123"
)

folder = "./downloads"
os.makedirs(folder, exist_ok=True)

with conn.cursor() as cur:
    # Getting most common cwe
    most_common_cwe_query = (
        "SELECT c.cwe_id, w.cwe_name, COUNT(cve_id) AS cve_count "
        "FROM cwe_classification c "
        "JOIN cwe w ON w.cwe_id = c.cwe_id "
        "GROUP BY c.cwe_id, w.cwe_name "
        "ORDER BY cve_count DESC "
        "LIMIT 15"
    )
    cur.execute(most_common_cwe_query)
    print("\nTop 15 CWEs:")
    for i, cwe_id in enumerate(cur.fetchall()):
        print(f"({i+1}): {cwe_id}")
    # SQL injection is 4th on the list CWE-89

    most_common_lang_query = (
        "SELECT fc.programming_language, COUNT(*) AS file_changes "
        "FROM file_change fc "
        "JOIN fixes f ON f.hash = fc.hash "
        "JOIN cwe_classification c ON c.cve_id = f.cve_id "
        "WHERE c.cwe_id = 'CWE-89' "
        "GROUP BY fc.programming_language "
        "ORDER BY file_changes DESC "
        "LIMIT 5"
    )
    cur.execute(most_common_lang_query)
    print("\n5 most common SQL injection languages:")
    for i, (lang, count) in enumerate(cur.fetchall()):
            print(f"({i+1}): {lang} ({count})")
    # MOST ARE IN PHP

    # find vulnerable code patterns
    code_patterns = (
        "SELECT mc.method_change_id, mc.name, mc.code "
        "FROM method_change mc "
        "JOIN file_change fc ON fc.file_change_id = mc.file_change_id "
        "JOIN fixes f ON f.hash = fc.hash "
        "JOIN cwe_classification c ON c.cve_id = f.cve_id "
        "WHERE c.cwe_id = 'CWE-89' "
        "AND fc.programming_language = 'PHP' "
        "AND mc.before_change = 'True' "
        "AND filename LIKE '%.php' "
        "AND f.score >= 65"
    )
    cur.execute(code_patterns)

    # make method map
    count = 0
    method_map = {}
    method_ids = []
    for method_id, name, code in cur:
        filename = folder + "/" + str(method_id) + ".php"
        method_map[method_id] = code
        method_ids.append(method_id)
        count += 1

    if "--extract_diffs" in argv:
        # Create diffs for recursive scrapper
        find_diffs = (
            "SELECT DISTINCT fc.file_change_id, fc.diff_parsed "
            "FROM file_change fc "
            "JOIN fixes f ON f.hash = fc.hash "
            "JOIN cwe_classification c ON c.cve_id = f.cve_id "
            "WHERE c.cwe_id = 'CWE-89' "
            "AND fc.programming_language = 'PHP' "
            "AND fc.diff_parsed IS NOT NULL "
            "AND f.score >= 65"
        )

        cur.execute(find_diffs)
        count = 0
        for file_change_id, diff_parsed in cur:
            parsed = ast.literal_eval(diff_parsed)
            file_name = folder + "/" + "diff_" + file_change_id + ".php"
            with open(file_name, "w", encoding="utf-8") as f:
                f.writelines(f"{text}\n" for _, text in parsed["deleted"])
            count += 1

        print(f"Wrote {count} methods to {folder}")

    # Finding a good base query
    SQL_INTERFACES = {
        "mysqli_query": r"\bmysqli_query\s*\(",
        "mysql_query": r"\bmysql_query\s*\(",
        "pg_query": r"\bpg_query\s*\(",
        "sqlite_query": r"\bsqlite_query\s*\(",
        "sqlsrv_query": r"\bsqlsrv_query\s*\(",
        "odbc_exec": r"\bodbc_exec\s*\(",
        "oci_parse": r"\boci_parse\s*\(",
        "query": r"->\s*query\s*\(",
        "exec": r"->\s*exec\s*\(",
        "prepare": r"->\s*prepare\s*\(",
        "multi_query": r"->\s*multi_query\s*\(",
        "real_query": r"->\s*real_query\s*\(",
    }

    INPUT_SOURCES = {
        "_GET": r"\$_GET\b",
        "_POST": r"\$_POST\b",
        "_REQUEST": r"\$_REQUEST\b",
        "_COOKIE": r"\$_COOKIE\b",
    }

    pattern_counts = Counter()
    sink_counts = Counter()
    input_counts = Counter()

    for code in method_map.values():
        if not code:
            continue

        interfaces = {
            name
            for name, pattern in SQL_INTERFACES.items()
            if re.search(pattern, code, re.IGNORECASE)
        }
        inputs = {
            name
            for name, pattern in INPUT_SOURCES.items()
            if re.search(pattern, code, re.IGNORECASE)
        }

        sink_counts.update(interfaces)
        input_counts.update(inputs)

        # Count each combination at most once per method.
        pattern_counts.update((interface, source) for interface in interfaces for source in inputs)

    print("\nMost common SQL interfaces:")
    for name, count in sink_counts.most_common():
        print(f"{name:<20} {count}")

    print("Most common input sources:")
    for name, count in input_counts.most_common():
        print(f"{name:<20} {count}")

    print("Most common interface/input combinations:")
    for (interface, source), count in pattern_counts.most_common(15):
        print(f"{interface:<20} {source:<20} {count}")

    if not pattern_counts:
        raise RuntimeError("No SQL interface/input combinations found.")

    # Select the most common combination.
    (best_sink, best_input), best_count = pattern_counts.most_common(1)[0]
    base_query = f'{best_sink} {best_input}'

    print(f"\nSelected BASE_QUERY: {base_query}")
    print(f"Supporting methods: {best_count}")


conn.close()
