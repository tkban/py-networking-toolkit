使用說明

需求

需安裝 [Npcap]（安裝時勾選「WinPcap API-compatible mode」）

安裝 scapy：pip install scapy

以系統管理員（Administrator）身分執行命令列

常用指令

列出可用介面：
python dhcp_discover_win.py --list

指定介面送出 1 個 Discover：
python dhcp_discover_win.py -i "Ethernet"

連續送出 5 個 Discover、每 0.5 秒一個、附帶 Hostname：
python dhcp_discover_win.py -i "Wi-Fi" -n 5 -d 0.5 --hostname TestHost

也可用介面索引選擇（由 --list 顯示的序號）：
python dhcp_discover_win.py -i 3

顯示封包 hexdump：
python dhcp_discover_win.py -i "Ethernet" --dump

功能重點

指定要發送封包的 interface

透過 -i/--iface 以名稱或清單序號選擇，程式會自動解析並綁定到該介面。

發送 DHCP Discover 封包

以 Scapy 建構 L2 廣播封包：Ether(dst=ff:ff:ff:ff:ff:ff)

IP 0.0.0.0 -> 255.255.255.255、UDP 68 -> 67、BOOTP/DHCP

自動帶入該介面 MAC（作為 BOOTP chaddr），並設定 DHCP broadcast flag。

預設 Parameter Request List 包含常見選項（1,3,6,12,15,26,28,51,58,59,43）。

若你想要新增選項（例如 Client Identifier、Vendor Class Identifier、Option 60/82 等），我可以直接幫你把程式擴充好。