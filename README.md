rd Lite

A beginner-friendly Python TCP Network Security Scanner.

## Overview

NetGuard Lite is an educational cybersecurity tool
that scans selected TCP ports on an authorized target
and identifies potentially exposed network services.

## Features

- TCP port scanning
- Common service identification
- Basic security risk indicators
- Custom port selection
- Scan duration reporting
- JSON report generation
- Windows and Linux support

## Technologies

- Python 3.9+
- Socket Programming
- JSON
- Unit Testing

## Installation

Clone the repository:

    git clone https://github.com/YOUR-USERNAME/netguard-lite.git

Navigate into the directory:

    cd netguard-lite

Create a virtual environment:

    python -m venv venv

Activate it on Windows:

    venv\Scripts\activate

Activate it on Linux:

    source venv/bin/activate

Install requirements:

    pip install -r requirements.txt

## Usage

Scan common ports:

    python netguard.py 127.0.0.1

Scan selected ports:

    python netguard.py 127.0.0.1 --ports 22,80,443

Scan a port range:

    python netguard.py 127.0.0.1 --ports 1-100

Generate a JSON report:

    python netguard.py 127.0.0.1 --output report.json

Change connection timeout:

    python netguard.py 127.0.0.1 --timeout 1

## Testing

Run:

    python -m unittest discover -s tests -v

## Security Notice

This tool is intended for educational and defensive
security assessments.

Only scan systems and networks that you own or have
explicit permission to assess.

Do not use this tool against unauthorized systems.

## Limitations

- TCP scanning only.
- No UDP scanning.
- No vulnerability exploitation.
- No operating-system fingerprinting.
- No authentication testing.
- Service identification is based on common port numbers,
  not actual service fingerprinting.

## License

MIT License
