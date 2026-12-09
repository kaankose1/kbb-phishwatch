#!/usr/bin/env bash
# KBB Sahte Alan Adı İzleme – tek komutla kurulum
#   ./kurulum.sh            kurar / günceller ve başlatır
#   ./kurulum.sh --sifirla  panel parolası ve doğrulama anahtarını yeniden üretir
set -euo pipefail
cd "$(dirname "$0")"

renk() { printf "\033[1;%sm%s\033[0m\n" "$1" "$2"; }
hata() { renk 31 "HATA: $1"; exit 1; }

command -v docker >/dev/null 2>&1 || hata "Docker kurulu değil. https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || hata "Docker Compose eklentisi (docker compose) bulunamadı."

rastgele() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-32}"; }
totp_anahtar() { head -c 20 /dev/urandom | base32 | tr -d '='; }

ayarla() {  # ayarla ANAHTAR DEGER
  if grep -q "^$1=" .env; then
    sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak
  else
    echo "$1=$2" >> .env
  fi
}

YENI_KIMLIK=0
if [ ! -f .env ]; then
  renk 36 "» .env oluşturuluyor (gizli değerler otomatik üretilecek)"
  cp .env.example .env
  ayarla POSTGRES_PASSWORD "$(rastgele 32)"
  ayarla REDIS_PASSWORD "$(rastgele 32)"
  ayarla SECRET_KEY "$(rastgele 48)"
  YENI_KIMLIK=1

  VARSAYILAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  echo
  echo "Panele nereden erişeceksiniz?"
  echo "  1) Yalnız bu sunucudan (127.0.0.1) – SSH tüneli ile kullanım"
  echo "  2) Kurum içi ağdan: ${VARSAYILAN_IP:-<sunucu-ic-ip>}"
  read -r -p "Seçim [2]: " SECIM || true
  if [ "${SECIM:-2}" = "1" ] || [ -z "$VARSAYILAN_IP" ]; then
    ayarla PANEL_BIND 127.0.0.1
  else
    ayarla PANEL_BIND "$VARSAYILAN_IP"
  fi
fi

if [ "${1:-}" = "--sifirla" ]; then YENI_KIMLIK=1; fi

if [ "$YENI_KIMLIK" = "1" ]; then
  PAROLA="$(rastgele 20)"
  TOTP="$(totp_anahtar)"
  ayarla ADMIN_PASSWORD "$PAROLA"
  ayarla ADMIN_TOTP_SECRET "$TOTP"
fi
chmod 600 .env

mkdir -p data/nrd/islenen
chmod -R a+rwX data/nrd

renk 36 "» İmajlar hazırlanıyor ve servisler başlatılıyor (ilk kurulum birkaç dakika sürebilir)"
docker compose up -d --build

renk 36 "» Panelin hazır olması bekleniyor"
for _ in $(seq 1 60); do
  DURUM="$(docker compose ps --format '{{.Health}}' api 2>/dev/null || true)"
  [ "$DURUM" = "healthy" ] && break
  sleep 3
done
[ "${DURUM:-}" = "healthy" ] || { docker compose logs --tail 50 migrate api; hata "Panel başlatılamadı (yukarıdaki loglara bakın)."; }

set -a; . ./.env; set +a
echo
renk 32 "✔ Kurulum tamamlandı"
echo "  Panel adresi : http://${PANEL_BIND}:${PANEL_PORT:-8080}/"
if [ "$YENI_KIMLIK" = "1" ]; then
  echo "  Kullanıcı    : ${ADMIN_USERNAME}"
  echo "  Parola       : ${ADMIN_PASSWORD}"
  echo "  2FA anahtarı : ${ADMIN_TOTP_SECRET}"
  URI="otpauth://totp/KBB-PhishWatch:${ADMIN_USERNAME}?secret=${ADMIN_TOTP_SECRET}&issuer=KBB-PhishWatch"
  echo
  echo "  Authenticator uygulamanıza (Google/Microsoft Authenticator vb.) ekleyin:"
  if command -v qrencode >/dev/null 2>&1; then
    qrencode -t ANSIUTF8 "$URI"
  else
    echo "  $URI"
    echo "  (Karekod görmek için: sudo apt install qrencode, ardından:"
    echo "   qrencode -t ANSIUTF8 '$URI')"
  fi
  renk 33 "  Bu bilgileri güvenli bir yere kaydedin; tekrar gösterilmez (.env dosyasında saklıdır)."
fi
