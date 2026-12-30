# Contributing

`vmlift` is an analysis and research project for authorized malware,
unknown-VM and protected-code investigations. Do not submit credentials,
private samples, guest identifiers, capture packages, or secrets.

## Development

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
python -m unittest discover -s tests -t .
python examples/make_demo_capture.py -o build/demo.vmt
python -m vmtrace validate build/demo.vmt
```

The host tools use only the Python standard library in this milestone.
Capture backends and symbolic engines are intentionally separate optional
components.
