# Suricata Network IDS Lab: Detecting a TCP SYN Port Scan

## Objective
Use Suricata to analyse a packet capture, review the default alerts, and write a custom rule that detects a TCP SYN port scan.

## Environment
- Kali Linux virtual machine
- Suricata 8.0.8
- Capture file: scan.pcap (2,396 packets, not uploaded)

## 1. Default rules
~~~bash
wc -l logs/fast.log
grep -v "invalid checksum" logs/fast.log
~~~
`wc -l` counts alert lines and `grep -v` hides the checksum messages.

Of 212 alert lines, 211 were invalid checksum messages. The other was a protocol mismatch on port 135. No port scan alert appeared.

![Default rules](screenshots/03-default-rules.png)

## 2. Custom rule
The rule is in [local.rules](local.rules). It alerts after 20 SYN packets from the source within 60 seconds.

The first version had no classification:

![First custom rule alert](screenshots/04-custom-rule-alert.png)

I added `classtype:attempted-recon` and ran it again:

~~~bash
sudo suricata -r scan.pcap -S local.rules -l logs3 -k none
~~~
`-r` reads the capture, `-S` loads only my rule, `-l` sets the log folder and `-k none` skips checksum checks.

## Result
The alert was classified as Attempted Information Leak with Priority 2.

![Classified alert](screenshots/05-classified-alert.png)

## Limitations
- The rule counts SYN packets, not different ports.
- A slower scan would be missed.
- It only watches one source and target.

## What I learned
- Default rules do not catch everything, so custom detections matter.
- Noisy alerts should be understood before they are filtered.
- Classification and priority help with alert triage.
