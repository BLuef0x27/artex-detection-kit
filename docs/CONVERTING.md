# Converting the Sigma rules (and where native EQL fits)

The kit's Sigma rules in `detections/siem-edr/sigma-*.yml` are **vendor-neutral and written to be
converted** to your SIEM/EDR query language with
**[sigma-cli](https://github.com/SigmaHQ/sigma-cli)** (the pySigma toolchain). You are not limited
to the KQL and SPL this repo ships — one Sigma rule targets *any* supported backend.

## Install

```bash
pip install sigma-cli \
  pysigma-backend-splunk \
  pysigma-backend-elasticsearch \
  pysigma-backend-microsoft365defender \
  pysigma-pipeline-sysmon
sigma list targets        # list all available backends
```

## Convert

These rules are `process_creation`-style logsources, so pass a field-mapping **pipeline**
(`-p sysmon` maps to Sysmon / Elastic ECS field names):

| Target platform | Command | Produces |
|---|---|---|
| Splunk | `sigma convert -t splunk -p sysmon detections/siem-edr/sigma-artex-behavioral.yml` | SPL |
| Microsoft Sentinel / Defender XDR | `sigma convert -t microsoft_xdr detections/siem-edr/sigma-artex-behavioral.yml` | KQL |
| **Elastic EQL** | `sigma convert -t eql -p sysmon detections/siem-edr/sigma-artex-behavioral.yml` | EQL |
| **Elastic ES\|QL** | `sigma convert -t esql -p sysmon detections/siem-edr/sigma-artex-behavioral.yml` | ES\|QL |
| Elastic Lucene / KQL-DSL | `sigma convert -t lucene -p sysmon detections/siem-edr/sigma-artex-behavioral.yml` | Lucene |
| ElastAlert | `sigma convert -t elastalert -p sysmon detections/siem-edr/sigma-artex-behavioral.yml` | ElastAlert YAML |

Other pySigma backends (QRadar, Loki/Grafana, Carbon Black, CrowdStrike, …) install and run the
same way — `pip install pysigma-backend-<name>`, then `sigma convert -t <name> …`.

## Native rules vs. Sigma conversion vs. native EQL

Three layers, by design:

1. **Curated native KQL / SPL** (`detections/siem-edr/*.kql`, `*.spl`) — tuned field names and
   thresholds for Sentinel/Defender and Splunk; paste-in ready.
2. **Sigma → anything** (`sigma-*.yml` + sigma-cli) — the portability layer. One rule converts to
   **Splunk, KQL, Elastic EQL/ES\|QL/Lucene, QRadar, Loki, …**, so Elastic shops are covered even
   where this repo ships no native Elastic file.
3. **Native EQL** (`detections/siem-edr/*.eql`) — adds what Sigma **cannot** express: multi-event
   **`sequence`** correlations. Sigma matches single events; a sequence like
   *web server spawns a shell, **then** that host runs recon tooling*
   (`eql-artex-web-to-tool-sequence.eql`) needs native EQL/ES\|QL or a SIEM correlation rule. The
   single-event forms (`eql-artex-web-to-shell.eql`, `eql-artex-enrichment-prober-ja4.eql`) are
   also here so Elastic users get drop-in ECS-field rules.

## Verified in CI

Every push runs the `sigma-eql` job in `.github/workflows/validate.yml`, which parses every
`.eql` file with Elastic's `eql` library and converts each Sigma rule to **Splunk and Elastic
EQL** — so "written to be converted" is checked, not just claimed.
