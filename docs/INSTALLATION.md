# Installation Guide

## Requirements

- Python 3.10 or newer.
- A supported Linux authentication/syslog text log, Windows Security Event Viewer XML export, or raw `.evtx` file.
- Terminal access and permission to read the source log.

Raw Windows `.evtx` files are supported through the optional `evtx` extra. Event Viewer CSV exports are not supported. For a Git installation, install the parser with `python -m pip install "python-evtx>=0.8.1"`; from a local clone, use `python -m pip install -e ".[dev,evtx]"`.

## Recommended: install from the Git repository

This installs the latest committed version from the project's default branch. For a stable, reproducible deployment, prefer a versioned Git tag or a release wheel.

### Linux and macOS

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/cybersentinel-cs/cybersentinel-loghunter.git"
# Optional: enable raw Windows EVTX import
python -m pip install "python-evtx>=0.8.1"
~~~

### Windows PowerShell

~~~powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/cybersentinel-cs/cybersentinel-loghunter.git"
~~~

If PowerShell blocks virtual-environment activation, use the environment's interpreter directly:

~~~powershell
.\.venv\Scripts\python.exe -m pip install "git+https://github.com/cybersentinel-cs/cybersentinel-loghunter.git"
.\.venv\Scripts\cs-loghunter.exe --version
~~~

## Install a release wheel

When a GitHub Release is published, download its .whl asset from the [Releases page](https://github.com/cybersentinel-cs/cybersentinel-loghunter/releases). Activate your virtual environment, then install the downloaded file:

~~~bash
python -m pip install ./cybersentinel_loghunter-<version>-py3-none-any.whl
~~~

Replace the placeholder with the exact wheel filename. The release also includes a source archive (.tar.gz).

## Verify the installation

~~~bash
cs-loghunter --version
cs-loghunter --help
~~~

The version command should print the installed CyberSentinel LogHunter version. If the command is not found, confirm that the virtual environment is activated or invoke the executable from its environment's Scripts/bin directory.

## Development installation

For contributors working from a clone:

~~~bash
git clone https://github.com/cybersentinel-cs/cybersentinel-loghunter.git
cd cybersentinel-loghunter
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,evtx]"
pytest
ruff check . --select E,F
~~~

On Windows PowerShell, activate the environment with .\.venv\Scripts\Activate.ps1.

## Platform and input support

| Input or platform | Support |
|---|---|
| Linux syslog/PAM authentication text logs | Parsing and analysis |
| Windows Security Event Viewer XML export | Import and summary |
| Windows .evtx binary files | Supported with optional `evtx` extra |
| Windows Event Viewer CSV export | Not supported |
| Live monitoring of Linux text log files | Supported |
| Live monitoring of Windows Event Logs | Not implemented |
| Dedicated Windows authentication detection rules | Not implemented yet |

Windows XML and EVTX records are normalized and retain their Event IDs. Current brute-force detection rules are SSH/Linux-focused; importing Windows events does not mean those SSH rules are applied to Windows records.
