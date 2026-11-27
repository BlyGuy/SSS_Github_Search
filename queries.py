import psycopg
import os
import ast

conn = psycopg.connect(
    host="localhost",
    port=5432,
    dbname="morefixes",
    user="morefixes_user",
    password="123"
)

folder = "./methods"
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
    for cwe_id in cur.fetchall():
        print(f"{cwe_id}")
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
    # MOST ARE IN PHP
    
    print(cur.fetchall())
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
    )
    cur.execute(code_patterns)
    count = 0
    method_map = {}
    method_ids = []
    for method_id, name, code in cur:
        filename = folder + "/" + str(method_id) + ".php"
        method_map[method_id] = code
        method_ids.append(method_id)
        count += 1


    find_diffs = (
        "SELECT DISTINCT fc.file_change_id, fc.diff_parsed "
        "FROM file_change fc "
        "JOIN fixes f ON f.hash = fc.hash "
        "JOIN cwe_classification c ON c.cve_id = f.cve_id "
        "WHERE c.cwe_id = 'CWE-89' "
        "AND fc.programming_language = 'PHP' "
        "AND fc.diff_parsed IS NOT NULL "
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
conn.close()