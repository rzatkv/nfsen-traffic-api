# NfSen Traffic API

API سبک و توکن‌دار برای گرفتن ترافیک مصرفی یک اینترفیس روتر در یک بازه‌ی زمانی،
مستقیم از فایل‌های خام `nfcapd` که کالکتور nfsen-ng روی دیسک ذخیره می‌کند.

- فقط پایتون استاندارد؛ هیچ پکیج اضافه‌ای لازم نیست.
- اسم اینترفیس مستقیم از جدول `netflow_meta.interfaces` در MySQL خوانده و به ifIndex
  ترجمه می‌شود؛ بعد با همان ifIndex ترافیک از فایل‌های nfcapd گرفته می‌شود.
  اگر MySQL در دسترس نباشد، فایل `/etc/nfsen-ng-interfaces.env` به‌عنوان جایگزین خوانده می‌شود.
- جهت ترافیک از دید مشتری:
  - **upload**: فلوهایی که اینترفیس ورودی‌شان (`in`) همین اینترفیس است.
  - **download**: فلوهایی که اینترفیس خروجی‌شان (`out`) همین اینترفیس است.
- تاریخ هم میلادی (`2026-12-01`) و هم شمسی (`1405/09/27`) قبول می‌شود.

## نصب روی سرور NfSen

```bash
git clone <repo-url>
cd nfsen-traffic-api
sudo bash install.sh
```

اسکریپت نصب توکن API را تولید و چاپ می‌کند و در `/etc/nfsen-traffic-api.env` ذخیره می‌کند.
همچنین کاربر فقط‌خواندنی `nfsen_api` را در MySQL می‌سازد (فقط `SELECT` روی جدول
`netflow_meta.interfaces`)؛ اگر ساخت خودکارش نشد، دستور SQL لازم را چاپ می‌کند تا
یک بار با پسورد روت MySQL اجرا کنید.

## توکن تست

توکن همان مقداری است که اسکریپت نصب چاپ می‌کند. هر وقت خواستید ببینیدش:

```bash
sudo grep API_TOKEN /etc/nfsen-traffic-api.env
```

برای ساختن توکن تازه‌ی دلخواه:

```bash
openssl rand -hex 32
# مقدار خروجی را جلوی API_TOKEN در /etc/nfsen-traffic-api.env بگذارید، بعد:
sudo systemctl restart nfsen-traffic-api
```
سرویس به‌صورت پیش‌فرض فقط روی `127.0.0.1:8088` گوش می‌دهد؛ برای دسترسی از بیرون،
پشت Nginx با HTTPS پروکسی‌اش کنید یا `API_BIND` را در فایل env عوض کنید.

## استفاده

```bash
curl -H "Authorization: Bearer <TOKEN>" \
  "http://127.0.0.1:8088/api/v1/traffic?interface=Port-channel2.1351&from=1405/09/01&to=1405/09/27"
```

پاسخ:

```json
{
  "router": "Cisco7606",
  "interface": "Port-channel2.1351",
  "label": "Port-channel2.1351 (Uplink-Main)",
  "ifindex": 60,
  "from": "2026-11-22 00:00:00",
  "to": "2026-12-18 23:59:59",
  "upload_bytes": 123456789,
  "download_bytes": 987654321,
  "total_bytes": 1111111110,
  "upload_packets": 100000,
  "download_packets": 200000,
  "flows": 54321
}
```

همین درخواست با POST و بدنه‌ی JSON هم کار می‌کند.
لیست اینترفیس‌ها: `GET /api/v1/interfaces` با همان توکن.
بررسی سلامت بدون توکن: `GET /health`.

## تنظیمات (متغیرهای محیطی)

| متغیر | پیش‌فرض |
|---|---|
| `API_TOKEN` | الزامی |
| `API_BIND` | `127.0.0.1` |
| `API_PORT` | `8088` |
| `NFLOW_DIR` | `/data/nfsen-ng/live/Cisco7606` |
| `INTERFACES_ENV` | `/etc/nfsen-ng-interfaces.env` |
| `NFDUMP_BIN` | `nfdump` |
| `ROUTER_NAME` | `Cisco7606` |
| `MYSQL_HOST` | `localhost` |
| `MYSQL_USER` | `nfsen_api` |
| `MYSQL_PASSWORD` | پسورد کاربر فقط‌خواندنی MySQL |
| `MYSQL_DB` | `netflow_meta` |

## نکته

فایل‌های nfcapd پنج‌دقیقه‌ای‌اند؛ فلویی که نیمه‌اش بیرون بازه باشد به نسبت مدت
هم‌پوشانی حساب می‌شود، پس لبه‌های بازه دقت زیر پنج دقیقه دارند.

## خروجی گروهی و کش (کارایی)

برای چند اینترفیس با یک درخواست:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"interfaces":["Port-channel2.1351","Port-channel2.2026"],"from":"1405/09/27","to":"1405/09/27"}' \
  http://127.0.0.1:8088/api/v1/traffic/batch
```

یا با GET و اینترفیس‌های جداشده با کاما در `interfaces`.

کارایی: فایل‌های پنج‌دقیقه‌ای nfcapd یکی‌یکی خوانده و داخل خود nfdump
تجمیع می‌شوند و جمع هر فایل تمام‌شده در کش SQLite
(`/var/lib/nfsen-traffic-api/cache.sqlite`) ذخیره می‌شود. درخواست تکراری یا
هم‌پوشان فقط فایل‌های جدید از آخرین درخواست را می‌خواند؛ پس بررسی هر
پنج دقیقه فقط هزینه‌ی خواندن یک فایل تازه را دارد و درخواست‌های هم‌زمان
هم کار را بین خودشان تقسیم نمی‌کنند، منتظر همان محاسبه می‌مانند.
