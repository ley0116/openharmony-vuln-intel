#!/usr/bin/env bash
# Fresh systemd installation. Never import a working directory's mutable data.
set -euo pipefail
umask 022
cd -- "$(dirname -- "$(readlink -f -- "$0")")/.."
dest=/opt/oh-intel
units=/etc/systemd/system
die() { printf '%s\n' "$1" >&2; exit 2; }
(( EUID == 0 )) || die "首次安装请用 sudo bash deploy/install-linux.sh"
(( $# == 0 )) || die "此脚本只用于首次安装，不接收参数"
[[ -d /run/systemd/system ]] || die "此脚本需要正在运行的 systemd，其他环境请运行 ./oh-intel init"
for cmd in systemctl useradd getent flock tar sha256sum awk; do
  command -v "$cmd" >/dev/null || die "缺少命令 $cmd"
done
for existing in "$dest" "$units/oh-intel.service" "$units/oh-intel-dashboard.service"; do
  [[ ! -e "$existing" && ! -L "$existing" ]] || die "已有 $existing，停止安装以保留原有部署"
done
if getent passwd oh-intel >/dev/null || getent group oh-intel >/dev/null; then
  die "已有同名用户或组 oh-intel，请检查已有部署"
fi

"${OH_PYTHON:-python3}" -I -c 'import sys,sqlite3,venv; sys.exit(sys.version_info < (3, 11))' ||
  die "需要 Python 3.11+、sqlite3 和 venv"
if [[ ! -d deploy/wheelhouse ]]; then
  "${OH_PYTHON:-python3}" -I -c 'import ensurepip' || die "从源码安装时请先安装 python3-venv"
fi

# Only install source, immutable inputs and the optional published seed.
install -d -m 0755 "$dest" "$dest/deploy"
install -m 0644 ./*.py dashboard.html products.txt mapping_sources.json public_references.json \
  version_profiles.json requirements.txt LINUX.md "$dest/"
install -m 0755 oh-intel "$dest/"
install -m 0644 deploy/linux.lock "$dest/deploy/"
if [[ -d deploy/wheelhouse ]]; then
  install -d -m 0755 "$dest/deploy/wheelhouse"
  install -m 0644 deploy/wheelhouse/*.whl "$dest/deploy/wheelhouse/"
fi
if [[ -f deploy/snapshot.tar.gz ]]; then
  install -m 0644 deploy/snapshot.tar.gz "$dest/deploy/"
fi
"$dest/oh-intel" init
chmod -R go+rX "$dest/.venv"
useradd --system --user-group --no-create-home --home-dir "$dest" --shell /usr/sbin/nologin oh-intel
chown -R oh-intel:oh-intel "$dest"/{cache,output,state,inbox}
chmod 0700 "$dest"/{cache,output,state,inbox}
if [[ ! -e /etc/oh-intel.env && ! -L /etc/oh-intel.env ]]; then
  install -o root -g root -m 0600 deploy/oh-intel.env.example /etc/oh-intel.env
fi
install -m 0644 deploy/oh-intel.service deploy/oh-intel-dashboard.service "$units/"
systemctl daemon-reload
printf '%s\n' '已安装，未自动启用采集或推送。'
if [[ -f "$dest/deploy/snapshot.tar.gz" ]]; then
  printf '%s\n' "先运行 sudo -u oh-intel $dest/oh-intel offline 和 sudo -u oh-intel $dest/oh-intel verify"
else
  printf '%s\n' "先运行 sudo -u oh-intel $dest/oh-intel bootstrap 和 sudo -u oh-intel $dest/oh-intel update"
fi
printf '%s\n' '启用本机看板和后台轮询：sudo systemctl enable --now oh-intel-dashboard oh-intel'
