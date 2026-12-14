from . import go, linux, mac, python, rego, windows

VALIDATORS = {
    "rego": rego.validate,
    "python": python.validate,
    "go": go.validate,
    "mac": mac.validate,
    "windows": windows.validate,
    "linux": linux.validate,
}
