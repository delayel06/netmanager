"""Machine-local Root CA lifecycle management for opt-in Deep Inspection.

Security invariants:
- CA private key lives strictly under gitignored `data/ca/`.
- CA installation/removal targets `CurrentUser\\Root` (never `LocalMachine\\Root`)
  and is invoked explicitly via CLI scripts (`scripts/install_ca.ps1`, `scripts/uninstall_ca.ps1`).
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


class CAManager:
    def __init__(self, ca_dir: Path) -> None:
        self.ca_dir = Path(ca_dir)
        self.ca_dir.mkdir(parents=True, exist_ok=True)

    @property
    def cert_pem_path(self) -> Path:
        return self.ca_dir / "mitmproxy-ca-cert.pem"

    @property
    def cert_cer_path(self) -> Path:
        return self.ca_dir / "mitmproxy-ca-cert.cer"

    @property
    def key_pem_path(self) -> Path:
        return self.ca_dir / "mitmproxy-ca.pem"

    def find_mitmdump(self) -> str | None:
        # Prefer mitmdump inside the active Python environment first
        venv_candidate = Path(sys.executable).parent / "mitmdump.exe"
        if venv_candidate.exists():
            return str(venv_candidate)
        return shutil.which("mitmdump")

    def ensure_ca_generated(self) -> tuple[bool, str]:
        """Generate the machine-local mitmproxy CA inside data/ca/ without starting a proxy."""
        if self.cert_cer_path.exists() and self.key_pem_path.exists():
            return True, f"Local CA already exists at {self.cert_cer_path}"
        try:
            from mitmproxy.certs import CertStore

            CertStore.from_store(self.ca_dir, "mitmproxy", 2048)
            if self.cert_cer_path.exists() or self.cert_pem_path.exists():
                return True, f"Generated local Root CA in {self.ca_dir}"
            return False, "CertStore ran but did not produce CA files."
        except ImportError:
            return (
                False,
                "mitmproxy is not installed. Run: .\\.venv\\Scripts\\pip install -r requirements-deep.txt",
            )
        except Exception as exc:
            return False, f"Failed to generate local CA: {exc}"

    def get_cert_sha1_thumbprint(self) -> str | None:
        """Compute SHA-1 thumbprint matching Windows certutil store lookup."""
        cert_file = self.cert_pem_path if self.cert_pem_path.exists() else self.cert_cer_path
        if not cert_file.exists():
            return None
        try:
            raw = cert_file.read_bytes()
            # Convert PEM to DER if needed
            if b"-----BEGIN CERTIFICATE-----" in raw:
                import base64

                lines = [
                    line.strip()
                    for line in raw.decode("ascii", errors="ignore").splitlines()
                    if line.strip() and not line.startswith("-----")
                ]
                der = base64.b64decode("".join(lines))
            else:
                der = raw
            return hashlib.sha1(der).hexdigest().lower()
        except Exception:
            return None

    def is_ca_trusted_in_windows(self) -> bool:
        """Check whether this project's local CA thumbprint is present in CurrentUser\\Root."""
        if sys.platform != "win32":
            return False
        thumb = self.get_cert_sha1_thumbprint()
        if not thumb:
            return False
        try:
            proc = subprocess.run(
                ["certutil", "-user", "-store", "Root"],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0:
                return False
            normalized = proc.stdout.lower().replace(" ", "")
            return thumb in normalized
        except Exception:
            return False

    def status(self) -> dict[str, Any]:
        mitmdump_path = self.find_mitmdump()
        exists = self.cert_cer_path.exists() or self.cert_pem_path.exists()
        thumb = self.get_cert_sha1_thumbprint() if exists else None
        trusted = self.is_ca_trusted_in_windows() if exists else False
        return {
            "mitmproxy_installed": mitmdump_path is not None,
            "mitmdump_path": mitmdump_path or "",
            "ca_dir": str(self.ca_dir),
            "ca_generated": exists,
            "ca_trusted_current_user": trusted,
            "ca_thumbprint": thumb or "",
        }
