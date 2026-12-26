# nfsen-ng feature parity checklist

| nfsen-ng capability | NetFlow Panel |
|---|---|
| Overview traffic graph + key figures | Dashboards + Explore, Grafana-like charts |
| Live graphs per source/interface | Series per interface, auto-refresh AJAX |
| Top Talkers by any statistic | Top Talkers page: src/dst IP, src/dst port, protocol, src/dst AS |
| Flows list, raw records, summary | Flows page with filter expression + summary |
| Filter builder + saved filters | Saved filters CRUD in Flows |
| Conversations Sankey/Matrix/table | Conversations page: flow bars + matrix + ranked table |
| Alerts threshold rules + history + cooldown | Alert rules CRUD (cooldown minutes) + alerts history |
| Health: import state, capture freshness, disk | Health page + gap/disk alerts |
| Settings/preferences | Settings page |
| Sources + interface names | Sources endpoint + netflow_meta.interfaces names |
| Time ranges, bits/bytes | Range presets + custom range |
| Hourly/daily/monthly/yearly detail | Usage Breakdown (hour/day/month/year) per interface |
| Users, API keys | Added (nfsen-ng has none): user management + API keys |
| Dashboard builder | Added: drag/resize panels |
| GeoIP enrichment | Not included: needs MaxMind DB/key (optional in nfsen-ng) |
| MCP server | Not included: optional/off by default in nfsen-ng |
| RRD/VictoriaMetrics backend | Replaced by MySQL aggregates (daily forever) |
