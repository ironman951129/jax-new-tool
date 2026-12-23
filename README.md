# JAX User Tool

A Python desktop utility for privacy-conscious checks:
- Email syntax and domain DNS resolution
- Phone-number numbering-plan validation (optional `phonenumbers`)
- Public IP lookup / approximate IP geolocation
- Local password strength check and SHA-256 demo hash
- Linux Wi-Fi list via `nmcli`
- Small TCP port check for a host you administer
- HTTP headers and TLS certificate inspection
- CSV/TXT session reports

## Requirements
- Python 3.10+
- Tkinter (usually included with Python; on Debian/Kali: `sudo apt install python3-tk`)
- Optional: `pip install -r requirements.txt`
- Linux Wi-Fi scan: NetworkManager / `nmcli`

## Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python jax_tool/app.py
```

On Debian/Kali, if Tkinter is missing:
```bash
sudo apt update
sudo apt install python3-tk network-manager
```

## Notes
- IP geolocation is approximate and uses the public `ipapi.co` service; it is not a person's exact address.
- Email validation checks syntax and whether the domain resolves. It does not prove mailbox ownership.
- Phone validation checks numbering-plan validity. It does not identify a subscriber.
- Password strength and SHA-256 demo hashing run locally. Password text is not logged or exported.
- Port checks are limited to 20 explicitly selected ports. Use only on hosts you administer.
- No credential capture, password theft, account access, or private subscriber lookup is implemented.
