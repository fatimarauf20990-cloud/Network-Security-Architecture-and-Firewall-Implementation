# Network Security Architecture and Firewall Implementation

**Group 16 · CS 353 · NUST Balochistan Campus**

Can an employee open an internal website while a visitor remains isolated? This VMware lab uses OPNsense to separate User, Guest and Server networks. Each Ubuntu VM runs its own test dashboard, so visitors can run a test even when they cannot reach the employee portal.

[Presentation (PDF)](01%20Presentation/Group16-Presentation-Revised.pdf) · [Dashboard demo (MP4)](02%20Dashboard%20demo/Group16%20-%20Live%20test%20console.mp4) · [Technical report](03%20Report/Technical-report.pdf)

## Try the demonstration

1. Launch **Group16 Live Tests** on User and click **Test server website**.
2. Repeat on Guest. The recorded User request returned HTTP 200. Guest timed out after four seconds.
3. On User, open **OPNsense → Firewall → Log Files → Live View**. Match the addresses, port and time to confirm the firewall decision. A timeout alone cannot establish the cause.

## Explore the project

- [Network diagram and test matrix](04%20Network%20and%20tests)
- [Lab screenshots, firewall decisions and packet captures](05%20Evidence)
- [Dashboard and portal source code](06%20Source)
- [Setup instructions](START%20HERE.txt)

The repository contains lab evidence. Keep it within the team and instructor group. VMware disks and installation media are excluded.
