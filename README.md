# Cap Report

Cap Report turns saved packet captures into an offline HTML report and CSV files. For Wi-Fi captures, it shows which client MAC addresses were observed on each SSID, BSSID, and channel, with first and last observation times. It groups readable DNS, NetBIOS Name Service (NBNS), mDNS, and LLMNR requests by SSID. [Download the script](cap_report.py).

## Requirements

Python 3.9 or later. The command-line tool uses the Python standard library. The optional desktop file picker requires Tkinter and a graphical session.

## Quick start

Save `cap_report.py` and run the commands below from the folder containing it and your captures. On Windows, use `py` in place of `python3`.

```bash
python3 cap_report.py "sample.pcapng"
python3 cap_report.py "*.cap" "*.pcap" "*.pcapng" --ssid "Office" "Guest" "Lab" -o "Report"
python3 cap_report.py "captures.zip" --ssid "Guest" --date 2026-04-03 --utc --strings
```

Open `report.html` in the output folder. With no arguments, the script opens the desktop file picker when available.

Keep wildcard patterns quoted so the script can expand them. Use `"*"` to include captures recognized by their file headers, including files without an extension. Use `"**/*.pcapng"` to search subfolders. Give ZIP archives by exact path. The script identifies access points in the captures and generates the report in one run.

## Common options

| Option | What it does |
| --- | --- |
| `--ssid "Office" "Guest" "Lab"` | Selects one or more Wi-Fi networks. Put capture paths before this option. Exact names take priority, followed by unique spelling matches that differ in case, spaces, underscores, or hyphens. |
| `--exact-ssid` | Requires an exact SSID match. Use `--literal-ssid "Office, West"` for a single name containing a comma. |
| `--include-hidden` | Includes unnamed BSSIDs in an SSID-filtered report. Their SSIDs stay hidden until the capture provides a name. |
| `--date YYYY-MM-DD` | Sets the initial date in the HTML client timeline. Other recorded dates remain selectable. |
| `--utc` | Uses UTC for timestamps and date grouping. The default uses the computer's local time zone. |
| `--strings` | Includes printable ASCII runs from readable TCP and UDP payloads. `--min-len` sets the minimum length, which defaults to 6. |
| `-o "Report"` | Sets the output folder name. If it already exists, the script creates a numbered folder. |

Run `python3 cap_report.py --help` for the full option list.

## Read the report

| Output | What to look for |
| --- | --- |
| `report.html` | Filter the client timeline by date, client MAC, or AP. Each other table can search all its rows or a selected column, with pagination for the results. |
| `access_points.csv`, `ap_totals.csv`, `clients.csv` | Inspect SSIDs, BSSIDs, channels, client evidence, observed counts, and observation times. |
| `clients_by_date.csv`, `bssid_changes.csv` | Follow the same client MAC across recorded dates. Changes show observed differences in BSSID sets between dates. |
| `bss_load.csv` | Compare the latest, minimum, and maximum station counts the AP advertised for each BSSID and date when a BSS Load element was captured. |
| `queries.csv`, `strings_by_ssid/` | Find readable name requests and per-SSID text exports. Multiple BSSIDs may advertise one SSID. |
| `locations.csv` | Count observed clients by AP floor or room when location information is available. |
| `mbssid_profiles.csv`, `ap_radio_links.csv` | Inspect advertised Multiple BSSID profiles or timing-based relationships on supported UniFi models. Each file appears when its evidence is available. |
| `capture_test_addresses.csv` | See test AP and station addresses recorded in supported hcxdumptool PCAPNG metadata. |

Use **Observed** for distinct client MAC addresses the capture recorded and **BSS Load** for the station counts an AP reported. The report labels clients **Two-way** for qualifying traffic in both directions, **Review** for weaker observations, and **Known test** for addresses supported by capture metadata or your test list. A locally administered address can belong to a real client.

## AP names and locations

The script uses LLDP and SSDP/UPnP information when the capture supports linking a name to an AP. A complete Wi-Fi Multiple BSSID profile can link a virtual BSSID to the transmitting BSSID across vendors. For `UAP-nanoHD`, `UAP-IW-HD`, `UAP-FlexHD`, `UAP-BeaconHD`, and `UDM`, model-specific inference also uses a matching address layout and repeated radio timing on the captured channel. Check **Name source** for the evidence behind a label.

For known AP names, rooms, or floors, add an optional `ap_inventory.csv` beside the captures. Use one row per BSSID. Only `BSSID` is required. `Management MAC` can link a known management interface to the wireless BSSID. The sample address below is fictional.

```csv
BSSID,Name,Floor,Room,Management MAC
02:11:22:33:44:55,Office AP,2,204,
```

For known test addresses, place one MAC per line in `test_macs.txt` beside the captures. Both settings files can be provided explicitly with `--inventory` and `--test-macs`. Use `--no-auto-settings` to skip automatic settings discovery.

## Capture limitations

Use raw 802.11 or Radiotap captures for Wi-Fi attribution. Ethernet captures can contain readable requests, with Wi-Fi fields left empty. Encrypted payloads stay unreadable, although exposed 802.11 headers can still provide client and BSSID observations. A changed client MAC appears as a separate address. Observation dates reflect when frames were captured, so the exact timing of a BSSID change can fall between captures.

Analyze captures you are authorized to inspect. Keep captures, generated reports, and populated settings files private when they contain MAC addresses, hostnames, network names, or readable payloads.
