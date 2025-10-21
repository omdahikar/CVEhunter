# CVEHunterAI

![Test Status](https://img.shields.io/badge/tests-passing-brightgreen)

A modern, professional Python tool for static code analysis and CVE hunting.

## Features

-   Type checking with mypy
-   Linting with flake8
-   Pre-commit hooks for code quality

-   Static analysis for Python code
-   Modular, extensible design
-   Professional code quality and documentation

## Setup

Install pre-commit (optional, for contributors):

```sh
pip install pre-commit
pre-commit install
```

```sh
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
```

## Usage

### Developer tasks

Run all checks:

```sh
make all
```

Run type checking:

```sh
make type-check
```

Run linting:

```sh
make lint
```

Run tests:

```sh
make test
```

### Command-line usage

```sh
python -m src.analyzer example.py
# or, if installed as a CLI:
python analyzer.py example.py
```

For other languages you can pass --lang. Supported: python, php, js

```sh
# PHP
python analyzer.py example.php --lang php

# JavaScript
python analyzer.py example.js --lang js
```

### Example output

```
Local static analysis findings:
1. Use of yaml.load detected. This can execute arbitrary constructors for untrusted data.
	Type: insecure-yaml-load
	CWE: CWE-20 / CWE-94
	Recommendation: Use yaml.safe_load() for untrusted input or validate the input before loading.
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md)
