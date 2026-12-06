import time
import logging
import os
import atexit
import json

import dotenv
import requests

import utils.database as db
from utils.enums import (
    PAUSED_SEMGREP_NO_RESULT,
    PAUSED_SEMGREP_FAILED,
    STEP_CLONED,
    STEP_SEMGREPING,
    STEP_SEMGREPED,
)
from utils.tools import runcommand

dotenv.load_dotenv("../.env")
logging.basicConfig(level=logging.INFO, format="%(levelname)s - %(message)s")
DL_FILE_PATH = "/tmp/newscan.php"
timeCounter = 0
SEMGREP_CMD = """
timeout 30 semgrep --config="p/sql-injection" --metrics=off --output /tmp/out.json --json $FILE 2>/dev/null >/dev/null
""".strip()
LOCK_FILENAME = "/tmp/0d-grep.running"


def timing_start():
    global timeCounter
    timeCounter = int(time.time() * 1000)


def timing_finish():
    return int(time.time() * 1000) - timeCounter


def pick_lock():
    os.remove(LOCK_FILENAME)


def main():
    while True:
        proj_id, _, _, file_github_url = db.fetch_project_at_step(STEP_CLONED)

        if proj_id is None or file_github_url is None:
            print("[*] Waiting for new projects ...")
            time.sleep(5)
            continue
        db.change_project_step(proj_id, STEP_SEMGREPING)
        timing_start()

        with open(DL_FILE_PATH, "wb") as f:
            f.write(requests.get(str(file_github_url), timeout=10).content)
        exit_code, out, err = runcommand(SEMGREP_CMD.replace("$FILE", DL_FILE_PATH))

        logging.info(out)
        if err != "":
            logging.error(err)
        db.add_timing_to_project(proj_id, "semgrep", timing_finish())
        if exit_code == 0:
            logging.info("Semgrep ran successfully")
            f = open("/tmp/out.json", encoding="utf-8")
            stuff = json.load(f)
            f.close()
            if len(stuff["results"]) > 0:
                db.save_semgrep_output(proj_id, json.dumps(stuff["results"]))
                logging.info("Semgrep found a possible vuln in %s", str(proj_id))
            else:
                db.pause_project(proj_id, PAUSED_SEMGREP_NO_RESULT)
                logging.info("Semgrep couldn't find a vuln in %s", str(proj_id))
        else:
            db.pause_project(proj_id, PAUSED_SEMGREP_FAILED)
            logging.info("Semgrep failed")
        db.change_project_step(proj_id, STEP_SEMGREPED)


if __name__ == "__main__":
    if os.path.isfile(LOCK_FILENAME):
        print("Already running")
        exit(0)
    open(LOCK_FILENAME, "w", encoding="utf-8").close()
    atexit.register(pick_lock)

    main()
    logging.info("All projects have been checked")
