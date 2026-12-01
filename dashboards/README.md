# Dashboards

Pre-built views of the three signal types the kit produces: **cloud identity velocity**, **AWS canary triggers** and **honeypot activity**. The Sentinel workbook also charts the **web-to-shell process-tree** hits.

| File | Platform | Panels |
|---|---|---|
| `sentinel/artex-detection-workbook.json` | Microsoft Sentinel workbook | Headline tiles, velocity by reason + top IPs, canary trigger log, process-tree hits, honeypot severity / tags / high-critical events |
| `splunk/artex_detection_overview.xml` | Splunk Simple XML dashboard | Headline singles, velocity by reason + top IPs, canary trigger log, honeypot severity / tags / high-critical events |
| `splunk/props.conf` | Splunk | `artex:honeypot` sourcetype for the honeypot's JSONL log |

All thresholds match the detections in `detections/` (more than 50 requests, more than 10 identities, or more than 3 User-Agents per source IP in 5 minutes). The decoy names default to the Terraform defaults (`svc-backup-prod-legacy`, `prod/payment-gateway/api-key`), and both dashboards expose them as inputs.

## Microsoft Sentinel

**Data needed:**
- `AWSCloudTrail` from the Amazon Web Services connector (velocity and canary panels).
- `DeviceProcessEvents` from the Microsoft Defender XDR connector (process-tree panels).
- The honeypot table below (honeypot panels). The workbook treats a missing honeypot table as zero events, so you can import it before the honeypot is connected.

**Import:** Sentinel → **Workbooks** → **Add workbook** → **Edit** → **Advanced editor** (`</>`) → paste the contents of `sentinel/artex-detection-workbook.json` → **Apply** → **Save**.

**Honeypot table.** Collect `events.jsonl` with the Azure Monitor Agent's *Custom JSON logs* (or *Custom text logs*) data collection rule into a DCR-based table named `ArtexHoneypot_CL`, using this transformation:

```kql
source
| extend d = parse_json(RawData)
| project
    TimeGenerated = todatetime(d.ts),
    SrcIp = tostring(d.src_ip),
    Method = tostring(d.method),
    Path = tostring(d.path),
    Status = toint(d.status),
    UserAgent = tostring(d.user_agent),
    Route = tostring(d.route),
    Tags = todynamic(d.tags),
    Severity = tostring(d.severity),
    RawData
```

If you name the table something else, change the workbook's **Honeypot table** parameter.

## Splunk

**Data needed:**
- CloudTrail as `sourcetype=aws:cloudtrail` (Splunk Add-on for AWS).
- The honeypot log as `sourcetype=artex:honeypot`: deploy `splunk/props.conf` to the forwarder and search heads, and monitor the log file (the `inputs.conf` example is at the top of `props.conf`).

**Import:** **Dashboards** → **Create New Dashboard** → **Classic Dashboards** → give it any title → **Source** → replace everything with the contents of `splunk/artex_detection_overview.xml` → **Save**.

Then set the **CloudTrail index** and **Honeypot index** inputs at the top to match your environment.

## Validation

CI parses both files on every push (`json.load` for the workbook, an XML parser for the Splunk dashboard) and checks that their thresholds match the detection rules. Neither file can be rendered without a live Sentinel workspace or Splunk instance, so after importing, confirm that each panel returns data, or a clean zero, for your environment.
