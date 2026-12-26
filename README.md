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

اسکریپت نصب توکن API را تولید و در `/etc/nfsen-traffic-api.env` ذخیره می‌کند؛ توکن و رمز دیتابیس هیچ‌وقت در خروجی نصب چاپ نمی‌شوند.
همچنین کاربر `nfsen_api` را در MySQL می‌سازد (`SELECT, INSERT, UPDATE, DELETE` روی جدول
`netflow_meta.interfaces`؛ برای ترافیک و لیست فقط `SELECT` لازم است و بقیه برای افزودن/ویرایش/حذف اینترفیس‌اند)؛ اگر ساخت خودکارش نشد، دستور دستی لازم را چاپ می‌کند تا
یک بار با پسورد روت MySQL اجرا کنید؛ رمز دیتابیس در آن دستور از فایل env روی خود سرور خوانده می‌شود و چاپ نمی‌شود.

## توکن تست

توکن در فایل env ذخیره شده است. هر وقت خواستید ببینیدش:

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
| `MYSQL_PASSWORD` | پسورد کاربر MySQL |
| `MYSQL_DB` | `netflow_meta` |
| `NFCAPD_PID` | `/data/nfsen-ng/nfcapd.pid` |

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

## مدیریت اینترفیس‌ها (MySQL)

هر چهار متد با همان توکن Bearer کار می‌کنند و مستقیم روی جدول
`netflow_meta.interfaces` می‌خوانند/می‌نویسند:

```bash
# لیست اینترفیس‌ها از MySQL
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8088/api/v1/interfaces

# افزودن اینترفیس جدید (router_name و description اختیاری‌اند؛
# router_name پیش‌فرض همان ROUTER_NAME است)
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"ifindex":84,"interface_name":"Port-channel2.2026","description":"Customer-A"}' \
  http://127.0.0.1:8088/api/v1/interfaces

# ویرایش اینترفیس (با ifindex در آدرس؛ PUT و PATCH هر دو کار می‌کنند)
curl -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"interface_name":"Port-channel2.2027","description":"Customer-B"}' \
  http://127.0.0.1:8088/api/v1/interfaces/84

# حذف اینترفیس
curl -X DELETE -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8088/api/v1/interfaces/84
```

در ویرایش، برای عوض‌کردن خود ifIndex فیلد `new_ifindex` و برای عوض‌کردن روتر
فیلد `new_router_name` را بفرستید. ifIndex یا نام تکراری برای همان روتر با
خطای `409` رد می‌شود و ویرایش یا حذف رکورد ناموجود `404` می‌دهد.

نصب‌های قدیمی که کاربر `nfsen_api` فقط `SELECT` دارد، برای افزودن/ویرایش/حذف یک بار
این دستور را با روت MySQL اجرا کنند (یا `install.sh` را دوباره اجرا کنند):

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON netflow_meta.interfaces TO 'nfsen_api'@'localhost';
FLUSH PRIVILEGES;
```

## همگام‌سازی خودکار با پنل nfsen-ng

پنل nfsen-ng لیست اینترفیس‌ها را از متغیر `NFSEN_INTERFACES` فقط هنگام
استارت سرویس می‌خواند؛ پس تغییر جدول MySQL به‌تنهایی در پنل دیده نمی‌شود.
برای همین بعد از هر افزودن/ویرایش/حذف موفق، API فایل
`/var/lib/nfsen-traffic-api/reload-interfaces` را لمس می‌کند و واحد
`nfsen-interfaces-sync.path` که اسکریپت نصب می‌سازد، فایل
`/etc/nfsen-ng-interfaces.env` را با
`/usr/local/bin/update-nfsen-interfaces.sh` دوباره تولید و سرویس
`nfsen-ng` را ری‌استارت می‌کند. پاسخ متدهای نوشتن فیلد
`nfsen_reload_requested` دارد. ری‌استارت فقط پنل/ایمپورتر nfsen-ng است و
جمع‌آوری nfcapd قطع نمی‌شود.

## جلوگیری از گپ جمع‌آوری (پرشدن دیسک / گیرکردن nfcapd)

بعد از حادثه‌ی ۲ دی ۱۴۰۵ (پرشدن دیسک، گیرکردن nfcapd و از دست رفتن سه روز
ترافیک بدون هیچ هشداری)، اسکریپت نصب این‌ها را هم می‌گذارد:

- **`GET /health`** (بدون توکن): علاوه بر `ok` قبلی، درصد و فضای خالی دیسک
  مسیر `NFLOW_DIR`، نام و سن جدیدترین فایل تمام‌شده‌ی `nfcapd`، زنده‌بودن
  پروسس nfcapd و `gap` را برمی‌گرداند. اگر بیش از ۱۰ دقیقه فایل تمام‌شده‌ی
  تازه‌ای نیامده باشد `gap: true` و `ok: false` است؛ دیسک بالای ۸۰٪
  `disk.warning` و بالای ۹۰٪ `disk.critical` (و `ok: false`) می‌شود.
  وضعیت HTTP برای سازگاری همیشه ۲۰۰ می‌ماند؛ مانیتورینگ باید روی
  `ok: false` یا `gap: true` هشدار بدهد.
- **`/usr/local/bin/nfsen-disk-guard.sh`** با کرون هر ۱۰ دقیقه: فایل‌های
  nfcapd قدیمی‌تر از ۳ روز را پاک می‌کند و تا وقتی دیسک بالای ۸۰٪ است،
  قدیمی‌ترین پوشه‌های روز را حذف می‌کند (پوشه‌ی امروز هیچ‌وقت حذف نمی‌شود).
  لاگ: `/var/log/nfsen-disk-guard.log`.
- **`/usr/local/bin/nfsen-nfcapd-watchdog.sh`** با کرون هر ۵ دقیقه: اگر
  پروسس nfcapd مرده باشد یا ۱۰ دقیقه فایل تازه‌ای نیامده باشد، پروسس
  گیرکرده را می‌کشد، `nfcapd.current.*` را پاک و nfcapd را با همان
  آرگومان‌های زنده‌ی سرور دوباره اجرا می‌کند. برای جلوگیری از حلقه‌ی
  ری‌استارت، حداکثر هر ۱۰ دقیقه یک بار ری‌استارت می‌کند.
  لاگ: `/var/log/nfsen-watchdog.log`.

عمداً برای خود nfcapd واحد systemd ساخته نمی‌شود: روی این سرور nfcapd دستی /
توسط nfsen-ng اجرا می‌شود و یک ناظر دوم با آن درگیر می‌شود (بایند دوباره روی
UDP 9996 و مسابقه‌ی pidfile). واچ‌داگ فقط وقتی جمع‌آوری واقعاً خراب است
دخالت می‌کند.

بررسی بعد از نصب:

```bash
curl -s http://127.0.0.1:8088/health
sudo crontab -l
sudo tail /var/log/nfsen-watchdog.log /var/log/nfsen-disk-guard.log
```

### Gap prevention (English summary)

After the 2026-12-23 disk-full outage (nfcapd stuck, three days of flows
lost silently), `install.sh` also installs: an extended `GET /health`
(disk usage of the `NFLOW_DIR` filesystem, newest finished nfcapd file
and its age, nfcapd process state, `gap: true` when no finished file
appeared for over 10 minutes, disk warning ≥80% / critical ≥90%,
`ok: false` on gap/critical/dead nfcapd; HTTP status stays 200 for
backward compatibility), a disk guard cron (`*/10`: delete nfcapd files
older than 3 days, then oldest day folders — never today's — while the
disk is over 80%), and an nfcapd watchdog cron (`*/5`: restart a dead or
stalled nfcapd with the live arguments, at most once per 10 minutes).
No systemd unit is created for nfcapd itself, because it is started
manually / by nfsen-ng and a second supervisor would fight it over
UDP 9996 and the pidfile.
