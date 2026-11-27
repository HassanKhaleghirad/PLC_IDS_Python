# سامانه آنلاین PLC S7comm IDS به Splunk

## چه کاری انجام می‌دهد؟
- TShark را به‌صورت خودکار در پس‌زمینه اجرا می‌کند.
- ترافیک TCP/102 را از رابط انتخاب‌شده دریافت می‌کند.
- فقط فریم‌هایی را که dissector وایرشارک به‌عنوان S7comm تشخیص داده است پردازش می‌کند.
- اطلاعات درخواست/پاسخ، نوع ROSCTR، شماره PDU، تابع، DB، Area و Address را استخراج می‌کند؛ هر فیلدی که در نسخه TShark موجود باشد.
- تمام پیام‌های S7comm را به Splunk می‌فرستد.
- برای Write غیرمجاز و دسترسی به DB خارج از allowlist رویداد هشدار جداگانه می‌فرستد.
- رویدادهایی که ارسالشان به HEC شکست بخورد در `spool/hec_failed.jsonl` نگهداری می‌شوند.

## نصب
1. فایل ZIP را در پوشه پروژه استخراج کنید.
2. از PowerShell با دسترسی Administrator وارد پوشه شوید.
3. بررسی کنید IP کارت شبکه Ethernet واقعاً `192.168.0.4` است.
4. مقدار `interface` در `config.json` را با شماره TShark رابط صحیح تنظیم کنید. مقدار اولیه `10` فقط مطابق فهرست رابطی است که در مکالمه گزارش شده بود.
5. `allow_write=false` را تا زمان تأیید سیاست مجاز بودن نوشتن تغییر ندهید.
6. اجرا:
   ```powershell
   .\install_and_run.ps1
   ```

## HEC Token
توکن را در فایل config یا کد ذخیره نکنید. برنامه متغیر محیطی `PLC_IDS_HEC_TOKEN` را می‌خواند. اسکریپت اجرا آن را در همان نشست PowerShell درخواست می‌کند. از توکن جدید استفاده کنید و توکنی را که قبلاً در گفتگو افشا شده بود لغو کنید.

## تست
پس از اجرای برنامه، در Splunk اجرا کنید:
```spl
index=security_logs sourcetype="plc:s7comm:ids"
| table _time event_type message_kind function rosctr_name pdu_reference db_number area address severity message
| sort - _time
```

فقط هشدارها:
```spl
index=security_logs sourcetype="plc:s7comm:ids" is_alert=true
| table _time event_type severity plc_ip reader_ip function db_number area address message
| sort - _time
```

## نکات مهم
- این برنامه از dissector خود Wireshark برای TCP reassembly و S7comm decoding استفاده می‌کند؛ parser مستقل TCP نیست.
- برای ترافیک Reader روی همین کامپیوتر، رابط Ethernet فیزیکی معمولاً باید انتخاب شود. اگر ارتباط از رابط دیگری عبور می‌کند، شماره را اصلاح کنید.
- `TShark` باید با مجوز مناسب Npcap اجرا شود. اجرای PowerShell به‌صورت Administrator برای شروع تست توصیه می‌شود.
- نسخه Wireshark شما باید فیلدهای S7comm را داشته باشد. برنامه در شروع، فیلدهای موجود را با `tshark -G fields` بررسی می‌کند.
- فیلدهای متنی چندمقداری ممکن است در نسخه‌های مختلف Wireshark متفاوت باشند؛ این نسخه فیلدهای پایه و متداول را استخراج می‌کند.
- تشخیص چرخه با زمان شروع burst درخواست‌ها انجام می‌شود و baseline موجود در config یک مقدار آزمایشگاهی اولیه است، نه آستانه قطعی صنعتی.
- `allow_write=false` هشدار می‌دهد؛ ترافیک را مسدود نمی‌کند. این IDS غیرفعال است و inline prevention انجام نمی‌دهد.
- برای همه پیام‌ها event ثبت می‌شود؛ هشدارها به‌صورت event جداگانه ارسال می‌شوند، پس ممکن است یک پیام اصلی و یک هشدار متناظر هر دو در Splunk دیده شوند.
- این نسخه برای اعتبارسنجی آزمایشگاهی است. پیش از استفاده عملیاتی باید با PCAP واقعی LOGO!، نسخه TShark و رفتار دقیق PLC آزمایش شود.
