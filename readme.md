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
- Pipeline must run either as **root** (recommended for Docker commands), or with Docker accessible to the current user (⚠️ this may reduce security).  
- CodeQL and Semgrep must be installed.  

### Instructions

```bash
# Clone repo
git clone https://github.com/JafarAkhondali/DotDotDefender.git
cd DotDotDefender

# Configure environment variables
cp env.example .env
nano .env 

# Run database image
sudo docker-compose up -d

# Set up Python environment 
python3 -m venv venv

# Below 3 steps must be done for each time you want to run the code
source ./venv/bin/activate
export PYTHONPATH=$(pwd)
pip3 install -r requirements.txt

# Install SemGrep CLI - https://semgrep.dev/docs/cli-reference
```

## Usage

This program consists of several components. Each one is designed to run independently, contributing to the overall pipeline:

1. **Scraper**  
   Searches for specific patterns of vulnerable code using GitHub Code Search feature.  
   File: `scrapper/recursive-scrapper.py`

2. **Static Analysis**  
   Validates the vulnerability by running **SemGrep** with specific payloads.  
   File: `sast/grep.py`

3. **Results Analysis**
   **TODO: document this**
