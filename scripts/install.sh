#!/usr/bin/env bash
set -euo pipefail

# X-Vault 一键部署与管理脚本（支持 Linux amd64 / arm64）
# 用法:
#   bash <(curl -Ls https://raw.githubusercontent.com/<YOUR_USER>/x-vault/main/scripts/install.sh)
#   bash <(curl -Ls ...install.sh) uninstall

REPO="${XVAULT_REPO:-guxi666/x-vault}"
INSTALL_DIR="/usr/local/x-vault"
DATA_DIR="/etc/x-vault"
BIN_PATH="/usr/local/bin/x-vault"
SERVICE_FILE="/etc/systemd/system/x-vault.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
PLAIN='\033[0m'

info()  { echo -e "${GREEN}[INFO]${PLAIN} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${PLAIN} $*"; }
error() { echo -e "${RED}[ERROR]${PLAIN} $*" >&2; exit 1; }

require_root() {
  [[ "${EUID}" -eq 0 ]] || error "请使用 root 权限运行此脚本（可先执行 sudo -i）"
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   ARCH="amd64"; XRAY_ARCH="64" ;;
    aarch64|arm64)  ARCH="arm64"; XRAY_ARCH="arm64-v8a" ;;
    *) error "不支持的系统架构: $(uname -m)" ;;
  esac
}

install_deps() {
  local pkgs=()
  command -v curl  >/dev/null 2>&1 || pkgs+=("curl")
  command -v unzip >/dev/null 2>&1 || pkgs+=("unzip")
  command -v sha256sum >/dev/null 2>&1 || pkgs+=("coreutils")
  [[ ${#pkgs[@]} -eq 0 ]] && return
  info "安装基础依赖: ${pkgs[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y "${pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "${pkgs[@]}"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "${pkgs[@]}"
  else
    error "无法识别包管理器，请手动安装 curl 和 unzip"
  fi
}

install_xray() {
  info "下载官方最新 Xray-core (linux-${XRAY_ARCH})..."
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  local url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
  local dgst_url="${url}.dgst"

  curl -fsSL "${url}" -o "${tmp_dir}/xray.zip"
  if curl -fsSL "${dgst_url}" -o "${tmp_dir}/xray.zip.dgst"; then
    local expected actual
    expected="$(awk '/SHA256/{print $2; exit}' "${tmp_dir}/xray.zip.dgst" || true)"
    actual="$(sha256sum "${tmp_dir}/xray.zip" | awk '{print $1}')"
    if [[ -n "${expected}" && "${expected}" != "${actual}" ]]; then
      error "Xray-core SHA256 校验失败！已中止安装。"
    fi
    info "Xray-core SHA256 校验通过"
  fi

  mkdir -p "${INSTALL_DIR}/bin"
  unzip -oq "${tmp_dir}/xray.zip" -d "${tmp_dir}/unpack"
  install -m 0755 "${tmp_dir}/unpack/xray" "${INSTALL_DIR}/bin/xray"
  [[ -f "${tmp_dir}/unpack/geoip.dat" ]] && install -m 0644 "${tmp_dir}/unpack/geoip.dat" "${INSTALL_DIR}/bin/geoip.dat"
  [[ -f "${tmp_dir}/unpack/geosite.dat" ]] && install -m 0644 "${tmp_dir}/unpack/geosite.dat" "${INSTALL_DIR}/bin/geosite.dat"
}

install_xvault_binary() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  local bin_name="x-vault-linux-${ARCH}"
  local base_url="https://github.com/${REPO}/releases/latest/download"

  info "尝试从 GitHub Releases 下载预编译包 (${bin_name}) 并验证 SHA256..."
  if curl -fsSL "${base_url}/${bin_name}" -o "${tmp_dir}/${bin_name}" && \
     curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"; then
    (cd "${tmp_dir}" && grep " ${bin_name}$" checksums.txt | sha256sum -c -) \
      || error "x-vault 二进制 SHA256 校验失败！已中止安装。"
    install -m 0755 "${tmp_dir}/${bin_name}" "${BIN_PATH}"
    info "x-vault 下载与校验成功"
    return
  fi

  warn "未检测到公开 Release，切换为从仓库源码现场透明编译（需要 Go 环境）..."
  command -v go >/dev/null 2>&1 || error "未找到 Release 且本机未安装 Go，请先推送 GitHub Release 或安装 Go 1.22+"
  curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" -o "${tmp_dir}/src.tar.gz"
  tar -xzf "${tmp_dir}/src.tar.gz" -C "${tmp_dir}"
  local src_dir
  src_dir="$(find "${tmp_dir}" -maxdepth 1 -type d -name 'x-vault-*' | head -n 1)"
  (cd "${src_dir}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}" .)
  chmod 0755 "${BIN_PATH}"
  info "源码编译完成"
}

write_systemd() {
  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=X-Vault Secure Xray-core Management Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} serve --data-dir ${DATA_DIR}
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR} ${INSTALL_DIR}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable x-vault >/dev/null 2>&1
}

detect_public_ip() {
  curl -fsSL4 --max-time 5 https://api.ipify.org 2>/dev/null \
    || curl -fsSL4 --max-time 5 https://ifconfig.me 2>/dev/null \
    || true
}

do_uninstall() {
  require_root
  info "停止并卸载 x-vault 服务..."
  systemctl stop x-vault 2>/dev/null || true
  systemctl disable x-vault 2>/dev/null || true
  rm -f "${SERVICE_FILE}" "${BIN_PATH}"
  rm -rf "${INSTALL_DIR}"
  systemctl daemon-reload
  warn "已卸载程序文件。配置数据保留在 ${DATA_DIR}，如需彻底清空请手动执行: rm -rf ${DATA_DIR}"
}

configure_after_install() {
  local pub_ip="$1"
  local init_args=(--data-dir "${DATA_DIR}" --host "${pub_ip}" --xray-bin "${INSTALL_DIR}/bin/xray")

  if [[ -r /dev/tty ]]; then
    echo
    local confirm=""
    read -r -p "是否自定义面板账号、密码、端口、路径和监听方式？[Y/n]: " confirm </dev/tty || true
    if [[ ! "${confirm}" =~ ^[Nn]$ ]]; then
      local custom_user="" custom_pass="" custom_port="" custom_path="" listen_choice="" custom_listen=""

      read -r -p "  1. 管理员账号（直接回车默认 admin）: " custom_user </dev/tty || true
      read -r -p "  2. 管理员密码（直接回车自动生成 16 位随机强密码）: " custom_pass </dev/tty || true
      read -r -p "  3. 面板访问端口（1-65535，直接回车随机生成）: " custom_port </dev/tty || true
      read -r -p "  4. 访问路径（如 / 或 /my-panel，直接回车保留随机隐藏路径）: " custom_path </dev/tty || true
      echo "  5. 选择面板监听方式："
      echo "     [1] 公网直接访问 (0.0.0.0，像老版 x-ui 一样直接 IP:端口 打开，建议进面板开启 2FA)"
      echo "     [2] 仅本机监听   (127.0.0.1，通过 SSH 隧道转发访问，公网扫不到，最安全)"
      read -r -p "  请输入序号 [1/2，默认 1]: " listen_choice </dev/tty || true

      case "${listen_choice}" in
        2) custom_listen="127.0.0.1" ;;
        *) custom_listen="0.0.0.0" ;;
      esac

      [[ -n "${custom_user}" ]]   && init_args+=(--user "${custom_user}")
      [[ -n "${custom_pass}" ]]   && init_args+=(--password "${custom_pass}")
      [[ -n "${custom_port}" ]]   && init_args+=(--port "${custom_port}")
      [[ -n "${custom_path}" ]]   && init_args+=(--path "${custom_path}")
      [[ -n "${custom_listen}" ]] && init_args+=(--listen "${custom_listen}")
    fi
  fi

  "${BIN_PATH}" init "${init_args[@]}"
}

main() {
  if [[ "${1:-}" == "uninstall" ]]; then
    do_uninstall
    exit 0
  fi

  require_root
  detect_arch
  install_deps
  mkdir -p "${INSTALL_DIR}/bin" "${DATA_DIR}"
  chmod 0700 "${DATA_DIR}"

  systemctl stop x-vault 2>/dev/null || true
  install_xray
  install_xvault_binary
  write_systemd

  local pub_ip
  pub_ip="$(detect_public_ip)"
  configure_after_install "${pub_ip}"

  systemctl restart x-vault
  info "x-vault 服务已启动！常用命令：x-vault status | x-vault reset-password [账号] [密码] | x-vault set-port <端口>"
}

main "$@"
