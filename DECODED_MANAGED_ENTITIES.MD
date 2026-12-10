# Decoded Managed Entities

This document lists every OMCI Managed Entity (ME) class that `omci.lua` currently
recognizes by name and decodes attribute-by-attribute (name + length per attribute,
per the `omci_def` table in the dissector).

**Total ME classes defined: 101**

## Supported ME classes

| Class ID | ME Name | Attributes | Notes |
|---:|---|---:|---|
| 2 | ONT Data | 1 |  |
| 4 | PON IF line card - Doesn't documented at ITU-T file G.984.4 | 6 |  |
| 5 | Cardholder | 9 |  |
| 6 | Circuit Pack | 14 |  |
| 7 | Software Image | 6 |  |
| 11 | PPTP Ethernet UNI | 15 |  |
| 14 | Interworking VCC termination point | 9 |  |
| 24 | Ethernet PM History Data | 16 |  |
| 40 | PON physical path termination point - Doesn't documented at ITU-T file G.984.4 | 1 |  |
| 44 | Vendor Specific | 1 |  |
| 45 | MAC Bridge Service Profile | 10 |  |
| 46 | MAC bridge configuration data | 8 |  |
| 47 | MAC bridge port configuration data | 14 |  |
| 48 | MAC bridge port designation data | 2 |  |
| 49 | MAC bridge port filter table data | 1 |  |
| 50 | MAC bridge port bridge table data | 1 |  |
| 51 | MAC Bridge PM History Data | 3 |  |
| 52 | MAC Bridge Port PM History Data | 7 |  |
| 53 | PPTP POTS UNI | 13 |  |
| 55 | **TBD** Voice PM history data | 0 | Name recognized only — attribute layout not yet defined |
| 58 | Voice service profile | 14 |  |
| 66 | **TBD** AAL2 SSCS protocol monitoring history data | 0 | Name recognized only — attribute layout not yet defined |
| 67 | IP port configuration data | 12 |  |
| 79 | MAC bridge port filter preassign table | 9 |  |
| 82 | PPTP Video UNI | 5 |  |
| 84 | VLAN tagging filter data | 3 |  |
| 89 | Ethernet PM History Data 2 | 3 |  |
| 90 | PPTP Video ANI | 16 |  |
| 91 | PPTP IEEE 802.11 UNI | 7 |  |
| 92 | IEEE 802.11 station management data 1 | 0 | Name recognized only — attribute layout not yet defined |
| 93 | IEEE 802.11 station management data 2 | 0 | Name recognized only — attribute layout not yet defined |
| 94 | IEEE 802.11 general purpose object | 0 | Name recognized only — attribute layout not yet defined |
| 95 | IEEE 802.11 MAC and PHY operation and antenna data | 0 | Name recognized only — attribute layout not yet defined |
| 96 | IEEE 802.11 performance monitoring history data | 0 | Name recognized only — attribute layout not yet defined |
| 97 | IEEE 802.11 PHY FHSS DSSS IR tables | 0 | Name recognized only — attribute layout not yet defined |
| 98 | Physical path termination point xDSL UNI part 1 | 0 | Name recognized only — attribute layout not yet defined |
| 99 | Physical path termination point xDSL UNI part 2 | 0 | Name recognized only — attribute layout not yet defined |
| 130 | 802.1P Mapper Service Profile | 13 |  |
| 131 | OLT-G | 4 |  |
| 132 | **TBD** Multicast interworking VCC termination point | 0 | Name recognized only — attribute layout not yet defined |
| 133 | ONT Power Shedding | 11 |  |
| 134 | IP host config data | 16 |  |
| 135 | IP Host Performance Monitoring History Data | 8 |  |
| 136 | TCP/UDP config data | 4 |  |
| 137 | Network address | 2 |  |
| 138 | VoIP config data | 8 |  |
| 139 | VoIP voice CTP | 4 |  |
| 141 | VoIP line status | 9 |  |
| 142 | VoIP media profile | 16 |  |
| 143 | RTP profile data | 8 |  |
| 145 | Network dial plan table | 6 |  |
| 148 | Authentication security method | 5 |  |
| 150 | SIP agent config data | 15 |  |
| 153 | SIP user data | 12 |  |
| 157 | Large string | 1 |  |
| 158 | ONT remote debug | 3 |  |
| 159 | Equipment protection profile | 5 |  |
| 160 | Equipment extension package | 2 |  |
| 171 | Extended VLAN tagging operation configuration data | 8 |  |
| 240 | ONT System MGMT | 0 | Name recognized only — attribute layout not yet defined |
| 253 | Loop detect | 4 |  |
| 256 | ONT-G | 13 |  |
| 257 | ONT2-G | 14 |  |
| 261 | PON TC adapter-G - Doesn't documented at ITU-T file G.984.4 | 6 |  |
| 262 | T-CONT | 3 |  |
| 263 | ANI-G | 16 |  |
| 264 | UNI-G | 5 |  |
| 266 | GEM interworking Termination Point | 8 |  |
| 267 | GEM Port PM History Data | 9 |  |
| 268 | GEM Port Network CTP | 8 |  |
| 271 | GAL TDM profile | 1 |  |
| 272 | GAL Ethernet profile | 1 |  |
| 273 | Threshold Data 1 | 7 |  |
| 274 | Threshold Data 2 | 7 |  |
| 275 | GAL TDM PM History Data | 5 |  |
| 276 | GAL Ethernet PM History Data | 3 |  |
| 277 | Priority queue-G | 16 |  |
| 278 | Traffic Scheduler-G | 4 |  |
| 279 | Protection data | 6 |  |
| 280 | Traffic descriptor | 8 |  |
| 281 | Multicast GEM interworking termination point | 10 |  |
| 287 | OMCI | 2 |  |
| 290 | Dot1X Port Extension Package | 12 |  |
| 291 | Dot1X configuration profile | 9 |  |
| 296 | Ethernet PM History Data 3 | 16 |  |
| 297 | Port mapping package-G | 9 |  |
| 309 | Multicast operations profile | 16 |  |
| 310 | Multicast subscriber config info | 5 |  |
| 311 | Multicast Subscriber Monitor | 5 |  |
| 312 | FEC PM History Data | 7 |  |
| 318 | File transfer controller | 12 |  |
| 321 | Ethernet Frame PM History Data DS | 16 |  |
| 322 | Ethernet Frame PM History Data US | 16 |  |
| 329 | Virtual Ethernet interface point | 5 |  |
| 332 | Enhanced security control | 12 |  |
| 334 | Ethernet frame extended PM | 23 |  |
| 340 | BBF TR-069 management server | 3 |  |
| 341 | GEM port network CTP performance monitoring history data | 7 |  |
| 345 | XG-PON downstream management performance monitoring history data | 16 |  |
| 347 | IPv6 host config data | 15 |  |
| 453 | Enhanced FEC performance monitoring history data | 7 |  |