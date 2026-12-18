&#x20;#Python Security \& Secret Scanner

A simple zero-dependency Python CLI tool that scans project files for hardcoded secrets (API keys, passwords) and risky patterns like eval(). It prints a colored summary in the terminal and saves a report.json file.



\## Features

* Scans subdirectories recursively (.py, .env, .yaml, .yml, .json, .js).



* Skips temporary/dependency folders (.git, \_\_pycache\_\_, venv, node\_modules) and the output report file itself.



* Classifies findings by severity (HIGH / MEDIUM) using Regex rules.



* Outputs a colored terminal summary and a structured report.json.



\## Usage

```bash

python scanner.py --path .

python scanner.py --path C:\\path\\to\\project --output custom\_report.json

```



\## Limitations

Uses line-based Regex matching only, so false positives may occur and it does not replace deep AST or dependency scanning.





