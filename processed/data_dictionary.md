# พจนานุรมข้อมูล: Android Malware Network Flow

## ข้อมูลชุดนี้
หนึ่งแถวคือหนึ่งโฟลว์ของการสื่อสารผ่านเครือข่าย มีคอลัมน์เป้าหมายคือ `label`

- แหล่งที่มา: https://www.kaggle.com/datasets/subhajournal/android-malware-detection
- ชื่อคอลัมน์และรูปแบบตรงกับผลลัพธ์ของเครื่องมือ CICFlowMeter คำอธิบายและหน่วยด้านล่างอ้างอิงนิยามทั่วไปของเครื่องมือนี้ ไม่ได้มาจากเอกสารของผู้เผยแพร่ชุดข้อมูล
- "ไปข้างหน้า" (fwd) คือทิศของแพ็กเก็ตแรกในโฟลว์ ส่วน "ย้อนกลับ" (bwd) คือทิศตรงข้าม

## รูปแบบไฟล์ `android_malware.csv`
- CSV คั่นด้วยจุลภาค, UTF-8 ไม่มี BOM, ขึ้นบรรทัดใหม่แบบ CRLF, มีหัวตาราง 1 บรรทัด
- ชื่อคอลัมน์เป็น snake_case
- คอลัมน์ชนิด integer ไม่มีจุดทศนิยม คอลัมน์ชนิด float คงตัวเลขตามต้นฉบับ ทศนิยมใช้จุด
- ไม่มีช่องว่าง, NaN หรือ Infinity

## การทำความสะอาดจากไฟล์ต้นฉบับ (355,630 แถว, 86 คอลัมน์)
| ขั้นตอน (ตามลำดับ) | แถวที่ลบ |
|---|---|
| ข้อมูลเสีย (ช่องว่างหรือค่าเลื่อนคอลัมน์) | 4 |
| ความยาวส่วนหัวหรือ segment size ติดลบ | 45 |
| ความยาวส่วนหัวเกิน 60 ไบต์ต่อแพ็กเก็ต หรือ segment size เกิน 60 | 16 |
| ค่าเวลาติดลบ | 560 |
| สถิติเวลาขัดกันเอง | 1 |
| protocol = 0 | 2,176 |
| ความยาวส่วนหัวน้อยกว่า 8 ไบต์ต่อแพ็กเก็ต หรือ segment size น้อยกว่า 8 | 24 |
| ค่า feature เหมือนกันแต่ label ต่างกัน (ลบทั้งกลุ่ม) | 6,343 |
| ค่า feature ซ้ำ (เก็บไว้ 1 แถว) | 4,061 |
| รวม | 13,230 |

คอลัมน์ที่ลบ 25 คอลัมน์: คอลัมน์ลำดับ, Flow ID, Source IP, Destination IP, Timestamp (เสี่ยงข้อมูลรั่ว), คอลัมน์ค่าคงที่ 12 คอลัมน์ และคอลัมน์ที่ค่าซ้ำกับคอลัมน์อื่น 8 คอลัมน์

## ข้อจำกัด
- การตรวจแถวซ้ำนับรวม `source_port` และ `destination_port` ถ้าไม่ใช้พอร์ตเป็น feature ต้องตัดแถวซ้ำใหม่
- ค่าที่สูงมากแต่เป็นไปได้ไม่ได้ถูกลบ
- คลาสไม่สมดุล และยังไม่ได้แบ่งชุด train/test
- การเก็บข้อมูลแต่ละคลาสกระจุกตามช่วงวันที่ ผลประเมินโมเดลจึงอาจสูงกว่าการใช้งานจริง

## Label (342,400 rows)
| label | rows | % |
|---|---|---|
| Android_Adware | 146,472 | 42.8 |
| Android_Scareware | 112,989 | 33.0 |
| Android_SMS_Malware | 59,483 | 17.4 |
| Benign | 23,456 | 6.9 |

## Columns (61)
| # | column | original | type | unit | description | min | max |
|---|---|---|---|---|---|---|---|
| 1 | `source_port` | Source Port | integer | หมายเลขพอร์ต | พอร์ตต้นทางของโฟลว์ | 68 | 65531 |
| 2 | `destination_port` | Destination Port | integer | หมายเลขพอร์ต | พอร์ตปลายทางของโฟลว์ | 25 | 65428 |
| 3 | `protocol` | Protocol | integer | รหัส | โปรโตคอลชั้นขนส่ง: 6 = TCP, 17 = UDP | 6 | 17 |
| 4 | `flow_duration` | Flow Duration | integer | ไมโครวินาที | ระยะเวลาของโฟลว์ | 1 | 119998705 |
| 5 | `total_fwd_packets` | Total Fwd Packets | integer | แพ็กเก็ต | จำนวนแพ็กเก็ตทิศไปข้างหน้า | 1 | 3766 |
| 6 | `total_bwd_packets` | Total Backward Packets | integer | แพ็กเก็ต | จำนวนแพ็กเก็ตทิศย้อนกลับ | 0 | 15439 |
| 7 | `total_fwd_packet_length` | Total Length of Fwd Packets | integer | ไบต์ | ความยาวรวมของแพ็กเก็ตทิศไปข้างหน้า | 0 | 2261417 |
| 8 | `total_bwd_packet_length` | Total Length of Bwd Packets | integer | ไบต์ | ความยาวรวมของแพ็กเก็ตทิศย้อนกลับ | 0 | 22327240 |
| 9 | `fwd_packet_length_max` | Fwd Packet Length Max | integer | ไบต์ | ความยาวแพ็กเก็ตสูงสุด ทิศไปข้างหน้า | 0 | 1460 |
| 10 | `fwd_packet_length_min` | Fwd Packet Length Min | integer | ไบต์ | ความยาวแพ็กเก็ตต่ำสุด ทิศไปข้างหน้า | 0 | 1460 |
| 11 | `fwd_packet_length_mean` | Fwd Packet Length Mean | float | ไบต์ | ความยาวแพ็กเก็ตเฉลี่ย ทิศไปข้างหน้า | 0 | 1460 |
| 12 | `fwd_packet_length_std` | Fwd Packet Length Std | float | ไบต์ | ส่วนเบี่ยงเบนมาตรฐานของความยาวแพ็กเก็ต ทิศไปข้างหน้า | 0 | 1032.375901 |
| 13 | `bwd_packet_length_max` | Bwd Packet Length Max | integer | ไบต์ | ความยาวแพ็กเก็ตสูงสุด ทิศย้อนกลับ | 0 | 1460 |
| 14 | `bwd_packet_length_min` | Bwd Packet Length Min | integer | ไบต์ | ความยาวแพ็กเก็ตต่ำสุด ทิศย้อนกลับ | 0 | 1460 |
| 15 | `bwd_packet_length_mean` | Bwd Packet Length Mean | float | ไบต์ | ความยาวแพ็กเก็ตเฉลี่ย ทิศย้อนกลับ | 0 | 1460 |
| 16 | `bwd_packet_length_std` | Bwd Packet Length Std | float | ไบต์ | ส่วนเบี่ยงเบนมาตรฐานของความยาวแพ็กเก็ต ทิศย้อนกลับ | 0 | 1002.677416 |
| 17 | `flow_bytes_per_s` | Flow Bytes/s | float | ไบต์/วินาที | อัตราข้อมูลของโฟลว์ | 0 | 170500000 |
| 18 | `flow_packets_per_s` | Flow Packets/s | float | แพ็กเก็ต/วินาที | อัตราแพ็กเก็ตของโฟลว์ | 0.016673 | 2000000 |
| 19 | `flow_iat_mean` | Flow IAT Mean | float | ไมโครวินาที | ช่วงเวลาระหว่างแพ็กเก็ต (IAT) เฉลี่ยของโฟลว์ | 1 | 119951391 |
| 20 | `flow_iat_std` | Flow IAT Std | float | ไมโครวินาที | ส่วนเบี่ยงเบนมาตรฐานของ IAT ของโฟลว์ | 0 | 84474035.02448 |
| 21 | `flow_iat_max` | Flow IAT Max | integer | ไมโครวินาที | IAT สูงสุดของโฟลว์ | 1 | 119951391 |
| 22 | `flow_iat_min` | Flow IAT Min | integer | ไมโครวินาที | IAT ต่ำสุดของโฟลว์ | 0 | 119951391 |
| 23 | `fwd_iat_total` | Fwd IAT Total | integer | ไมโครวินาที | ผลรวม IAT ทิศไปข้างหน้า | 0 | 119997829 |
| 24 | `fwd_iat_mean` | Fwd IAT Mean | float | ไมโครวินาที | IAT เฉลี่ย ทิศไปข้างหน้า | 0 | 119951391 |
| 25 | `fwd_iat_std` | Fwd IAT Std | float | ไมโครวินาที | ส่วนเบี่ยงเบนมาตรฐานของ IAT ทิศไปข้างหน้า | 0 | 84783128.3691 |
| 26 | `fwd_iat_max` | Fwd IAT Max | integer | ไมโครวินาที | IAT สูงสุด ทิศไปข้างหน้า | 0 | 119951391 |
| 27 | `fwd_iat_min` | Fwd IAT Min | integer | ไมโครวินาที | IAT ต่ำสุด ทิศไปข้างหน้า | 0 | 119951391 |
| 28 | `bwd_iat_total` | Bwd IAT Total | integer | ไมโครวินาที | ผลรวม IAT ทิศย้อนกลับ | 0 | 119973610 |
| 29 | `bwd_iat_mean` | Bwd IAT Mean | float | ไมโครวินาที | IAT เฉลี่ย ทิศย้อนกลับ | 0 | 119225812 |
| 30 | `bwd_iat_std` | Bwd IAT Std | float | ไมโครวินาที | ส่วนเบี่ยงเบนมาตรฐานของ IAT ทิศย้อนกลับ | 0 | 84670138.36232 |
| 31 | `bwd_iat_max` | Bwd IAT Max | integer | ไมโครวินาที | IAT สูงสุด ทิศย้อนกลับ | 0 | 119851956 |
| 32 | `bwd_iat_min` | Bwd IAT Min | integer | ไมโครวินาที | IAT ต่ำสุด ทิศย้อนกลับ | 0 | 119225812 |
| 33 | `fwd_psh_flags` | Fwd PSH Flags | integer | ตัวบ่งชี้/จำนวน | แฟล็ก PSH ทิศไปข้างหน้า (ในข้อมูลต้นฉบับมีค่าตรงกับ SYN Flag Count ทุกแถวที่สมบูรณ์) | 0 | 1 |
| 34 | `fwd_header_length` | Fwd Header Length | integer | ไบต์ | ความยาวส่วนหัวรวม ทิศไปข้างหน้า | 8 | 112104 |
| 35 | `bwd_header_length` | Bwd Header Length | integer | ไบต์ | ความยาวส่วนหัวรวม ทิศย้อนกลับ | 0 | 494056 |
| 36 | `fwd_packets_per_s` | Fwd Packets/s | float | แพ็กเก็ต/วินาที | อัตราแพ็กเก็ตทิศไปข้างหน้า | 0.008455 | 2000000 |
| 37 | `bwd_packets_per_s` | Bwd Packets/s | float | แพ็กเก็ต/วินาที | อัตราแพ็กเก็ตทิศย้อนกลับ | 0 | 500000 |
| 38 | `packet_length_min` | Min Packet Length | integer | ไบต์ | ความยาวแพ็กเก็ตต่ำสุดของโฟลว์ | 0 | 1208 |
| 39 | `packet_length_max` | Max Packet Length | integer | ไบต์ | ความยาวแพ็กเก็ตสูงสุดของโฟลว์ | 0 | 1460 |
| 40 | `packet_length_mean` | Packet Length Mean | float | ไบต์ | ความยาวแพ็กเก็ตเฉลี่ยของโฟลว์ | 0 | 1373.111111 |
| 41 | `packet_length_std` | Packet Length Std | float | ไบต์ | ส่วนเบี่ยงเบนมาตรฐานของความยาวแพ็กเก็ต | 0 | 842.931393 |
| 42 | `packet_length_variance` | Packet Length Variance | float | ไบต์ยกกำลังสอง | ความแปรปรวนของความยาวแพ็กเก็ต | 0 | 710533.333333 |
| 43 | `fin_flag_count` | FIN Flag Count | integer | ตัวบ่งชี้/จำนวน | ค่าแฟล็ก FIN ของโฟลว์ | 0 | 1 |
| 44 | `psh_flag_count` | PSH Flag Count | integer | ตัวบ่งชี้/จำนวน | ค่าแฟล็ก PSH ของโฟลว์ | 0 | 1 |
| 45 | `ack_flag_count` | ACK Flag Count | integer | ตัวบ่งชี้/จำนวน | ค่าแฟล็ก ACK ของโฟลว์ | 0 | 1 |
| 46 | `urg_flag_count` | URG Flag Count | integer | ตัวบ่งชี้/จำนวน | ค่าแฟล็ก URG ของโฟลว์ | 0 | 1 |
| 47 | `down_up_ratio` | Down/Up Ratio | integer | อัตราส่วน | อัตราส่วนปริมาณฝั่งดาวน์โหลดต่อฝั่งอัปโหลด | 0 | 75 |
| 48 | `average_packet_size` | Average Packet Size | float | ไบต์ | ขนาดแพ็กเก็ตเฉลี่ย | 0 | 1812 |
| 49 | `init_win_bytes_fwd` | Init_Win_bytes_forward | integer | ไบต์ | ขนาด TCP window เริ่มต้น ทิศไปข้างหน้า (-1 = ไม่มีค่า, เป็นการตีความ) | -1 | 65535 |
| 50 | `init_win_bytes_bwd` | Init_Win_bytes_backward | integer | ไบต์ | ขนาด TCP window เริ่มต้น ทิศย้อนกลับ (-1 = ไม่มีค่า, เป็นการตีความ) | -1 | 65535 |
| 51 | `fwd_act_data_packets` | act_data_pkt_fwd | integer | แพ็กเก็ต | จำนวนแพ็กเก็ตที่มีข้อมูล (payload) ทิศไปข้างหน้า | 0 | 1585 |
| 52 | `fwd_min_segment_size` | min_seg_size_forward | integer | ไบต์ | ค่า segment size ต่ำสุดที่ CICFlowMeter บันทึก ทิศไปข้างหน้า | 8 | 60 |
| 53 | `active_mean` | Active Mean | float | ไมโครวินาที | เวลาเฉลี่ยที่โฟลว์อยู่ในสถานะ active ก่อนว่าง | 0 | 97184879 |
| 54 | `active_std` | Active Std | float | ไมโครวินาที | ส่วนเบี่ยงเบนมาตรฐานของเวลา active | 0 | 40208152.913621 |
| 55 | `active_max` | Active Max | integer | ไมโครวินาที | เวลา active สูงสุด | 0 | 97184879 |
| 56 | `active_min` | Active Min | integer | ไมโครวินาที | เวลา active ต่ำสุด | 0 | 97184879 |
| 57 | `idle_mean` | Idle Mean | float | ไมโครวินาที | เวลาเฉลี่ยที่โฟลว์ว่างก่อนกลับมา active | 0 | 119951391 |
| 58 | `idle_std` | Idle Std | float | ไมโครวินาที | ส่วนเบี่ยงเบนมาตรฐานของเวลาว่าง | 0 | 77373026.897286 |
| 59 | `idle_max` | Idle Max | integer | ไมโครวินาที | เวลาว่างสูงสุด | 0 | 119951391 |
| 60 | `idle_min` | Idle Min | integer | ไมโครวินาที | เวลาว่างต่ำสุด | 0 | 119951391 |
| 61 | `label` | Label | category | หมวดหมู่ | คลาสเป้าหมาย: Android_Adware, Android_Scareware, Android_SMS_Malware, Benign |  |  |

## ชุดสำหรับโมเดลที่ไวต่อสเกล: `android_malware_model.csv`
- แถวและลำดับเดียวกับ `android_malware.csv` ใช้กับ SVM, KNN, Neural Network
- เพิ่มคอลัมน์ `has_bwd_window` (integer 0/1) ก่อน `label`
- ใน `init_win_bytes_fwd` และ `init_win_bytes_bwd` แทน -1 ด้วย 0
- ยังไม่ได้ปรับสเกล ให้ fit การปรับสเกลจากชุด train เท่านั้น
- โมเดลแบบต้นไม้ใช้ `android_malware.csv` ได้เลย
- พจนานุกรมแบบตาราง: `data_dictionary_model.csv`
