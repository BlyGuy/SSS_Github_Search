# SQL Injection GitHub Search

Uses GitHub Search and Semgrep to automatically find repositories with code that is potentially vulnerable to SQL injection.

## Original Repository and Paper

This project is based on the paper [Eradicating the Unseen: Detecting, Exploiting, and Remediating a Path Traversal Vulnerability across GitHub](https://dl.acm.org/doi/10.1145/3708821.3736220)  
_Jafar Akhoundali, Hamidreza Hamidi, Kristian Rietveld, Olga Gadyatskaya - Published in Asia CCS 2025_
And uses some partial code from the [DotDotDefender](https://github.com/JafarAkhondali/DotDotDefender/) repository.

## 🔧 Installation

This program was developed and tested on **GNU/Linux**, and partially tested on **macOS**.  
**Windows/WSL are not tested nor recommended.** Running the project inside a docker container(DIND) is not recommended as this way the nested containers can bypass the sandbox.

Please read the instructions carefully before running the program, as incorrect usage may result in **spamming reports**.  

### Requirements

- Docker and Docker Compose installed and available in your CLI.  
- uv needs to be installed on the system
- Pipeline must run either as **root** (recommended for Docker commands), or with Docker accessible to the current user (⚠️ this may reduce security).  
- [Semgrep](https://docs.semgrep.dev/getting-started/quickstart#linux) must be installed.  

### Instructions

```shell
# Clone repo
git clone https://github.com/BlyGuy/SSS_Github_Search.git
cd SSS_Github_Search

# Configure environment variables
cp env.example .env
nano .env

# Download MoreFixes database
wget https://zenodo.org/records/20776007/files/dump-2026-06-20.sql.gz?download=1

# Run database images
sudo docker-compose up -d

# get python dependancies
uv sync

# extract diffs from MoreFixes database
uv run queries.py --extract_diffs
```

## Usage

This program consists of several components. Each one is designed to run independently, contributing to the overall pipeline:

### Scraper  

Searches for specific patterns of vulnerable code using GitHub Code Search feature.  
File: `scrapper/recursive-scrapper.py`

```shell
PYTHONPATH=$(pwd) uv run scrapper/recursive-scrapper.py
```

### Static Analysis  

Validates the vulnerability by running **SemGrep** with specific payloads.  
File: `sast/grep.py`

```shell
PYTHONPATH=$(pwd) uv run sast/grep.py
```

3. **Results Analysis**



```shell
# MoreFixes analysis
uv run queries.py --extract_diffs

# Pipeline results analysis
uv run show_findings.py --sort stars
uv run plot_stars.py
```
