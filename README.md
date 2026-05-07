# DNS Packet Inspector

A small C++17 command-line DNS client that builds raw UDP DNS queries, sends them to a selected resolver, and decodes the response packet.

## Academic Integrity Notice

This project originated from my CSCE 612 coursework. It is shared for portfolio and reference purposes only. Copying code, submitting derived work, or using this repository to complete coursework may violate the Aggie Honor Code or another institution's academic integrity policy. Responsibility for any misuse belongs to the person who copies, references, or submits the work improperly, not to me.

## Highlights

- Hand-built DNS header and question encoding.
- A-record and reverse PTR lookup support.
- DNS name compression parsing with loop and bounds checks.
- Answer, authority, and additional-section decoding.
- Retry and timeout handling over UDP.
- Cross-platform socket support for Windows, macOS, and Linux.

## Build

```bash
cmake -S . -B build
cmake --build build
```

On Windows with Visual Studio:

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

## Run

Forward lookup:

```bash
./build/dns-packet-inspector example.com 8.8.8.8
```

Reverse lookup:

```bash
./build/dns-packet-inspector 8.8.8.8 8.8.8.8
```

On Visual Studio generators, the executable is usually under `build\Release\`.
