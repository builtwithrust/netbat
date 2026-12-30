# Changelog

The section of a version becomes the text of its release.

## [Unreleased]

## [0.0.1] - 2026-12-30

The first version.

- An IP and port scanner for Windows 10 and 11, with network tools: a route monitor, a ping graph, the
  PC's own sockets, DNS, WHOIS, TLS and HTTP checks. What it does is in the [README](https://github.com/builtwithrust/netbat#readme).
- To use it, unpack the zip into a folder of its own and start `netbat.exe`. There is no installer: settings and
  data stay next to the exe. It needs the WebView2 runtime, which Windows 11 has.
- Windows may warn about an unknown publisher: the exe has no code-signing certificate.
- Later versions arrive by themselves. About says how often it checks, and only downloads signed by the author are
  installed.
