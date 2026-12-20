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
MENU_PATH="/usr/local/bin/xv"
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

  local url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip"
  local dgst_url="${url}.dgst"

  curl -fsSL "${url}" -o "${tmp_dir}/xray.zip"
  if curl -fsSL "${dgst_url}" -o "${tmp_dir}/xray.zip.dgst"; then
    local expected actual
    expected="$(awk '/SHA256/{print $2; exit}' "${tmp_dir}/xray.zip.dgst" || true)"
    actual="$(sha256sum "${tmp_dir}/xray.zip" | awk '{print $1}')"
    if [[ -n "${expected}" && "${expected}" != "${actual}" ]]; then
      rm -rf "${tmp_dir}"
      error "Xray-core SHA256 校验失败！已中止安装。"
    fi
    info "Xray-core SHA256 校验通过"
  fi

  mkdir -p "${INSTALL_DIR}/bin"
  unzip -oq "${tmp_dir}/xray.zip" -d "${tmp_dir}/unpack"
  install -m 0755 "${tmp_dir}/unpack/xray" "${INSTALL_DIR}/bin/xray"
  [[ -f "${tmp_dir}/unpack/geoip.dat" ]] && install -m 0644 "${tmp_dir}/unpack/geoip.dat" "${INSTALL_DIR}/bin/geoip.dat"
  [[ -f "${tmp_dir}/unpack/geosite.dat" ]] && install -m 0644 "${tmp_dir}/unpack/geosite.dat" "${INSTALL_DIR}/bin/geosite.dat"
  rm -rf "${tmp_dir}"
}

install_xvault_binary() {
  local tmp_dir
  tmp_dir="$(mktemp -d)"

  local bin_name="x-vault-linux-${ARCH}"
  local base_url="https://github.com/${REPO}/releases/latest/download"

  info "尝试从 GitHub Releases 下载预编译包 (${bin_name}) 并验证 SHA256..."
  if curl -fsSL "${base_url}/${bin_name}" -o "${tmp_dir}/${bin_name}" && \
     curl -fsSL "${base_url}/checksums.txt" -o "${tmp_dir}/checksums.txt"; then
    if ! (cd "${tmp_dir}" && grep " ${bin_name}$" checksums.txt | sha256sum -c -); then
      rm -rf "${tmp_dir}"
      error "x-vault 二进制 SHA256 校验失败！已中止安装。"
    fi
    install -m 0755 "${tmp_dir}/${bin_name}" "${BIN_PATH}"
    rm -rf "${tmp_dir}"
    info "x-vault 下载与校验成功"
    return
  fi

  warn "未检测到公开 Release，切换为从仓库源码现场透明编译（需要 Go 环境）..."
  command -v go >/dev/null 2>&1 || { rm -rf "${tmp_dir}"; error "未找到 Release 且本机未安装 Go，请先推送 GitHub Release 或安装 Go 1.22+"; }
  curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" -o "${tmp_dir}/src.tar.gz"
  tar -xzf "${tmp_dir}/src.tar.gz" -C "${tmp_dir}"
  local src_dir
  src_dir="$(find "${tmp_dir}" -maxdepth 1 -type d -name 'x-vault-*' | head -n 1)"
  (cd "${src_dir}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}" .)
  chmod 0755 "${BIN_PATH}"
  rm -rf "${tmp_dir}"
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
  rm -f "${SERVICE_FILE}" "${BIN_PATH}" "${MENU_PATH}"
  rm -rf "${INSTALL_DIR}"
  systemctl daemon-reload
  warn "已卸载程序文件。配置数据保留在 ${DATA_DIR}，如需彻底清空请手动执行: rm -rf ${DATA_DIR}"
}

install_menu_script() {
  cat > "${MENU_PATH}" <<'MENU_EOF'
#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="/etc/x-vault"
REPO="${XVAULT_REPO:-guxi666/x-vault}"

GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

pause() {
  echo
  read -r -p "按回车返回主菜单..." _ </dev/tty || true
}

show_menu() {
  clear 2>/dev/null || true
  echo -e "${CYAN}==================================================${PLAIN}"
  echo -e "        ${GREEN}X-Vault 面板数字运维菜单${PLAIN}"
  echo -e "${CYAN}==================================================${PLAIN}"
  echo -e "  ${GREEN}1.${PLAIN} 查看当前面板访问地址与运行状态"
  echo -e "  ${GREEN}2.${PLAIN} 启动 X-Vault 服务"
  echo -e "  ${GREEN}3.${PLAIN} 停止 X-Vault 服务"
  echo -e "  ${GREEN}4.${PLAIN} 重启 X-Vault 服务"
  echo -e "  ${GREEN}5.${PLAIN} 自定义修改管理员账号与密码"
  echo -e "  ${GREEN}6.${PLAIN} 修改面板访问端口"
  echo -e "  ${GREEN}7.${PLAIN} 修改面板访问路径（如 / 或 /p/secret）"
  echo -e "  ${GREEN}8.${PLAIN} 切换监听模式（公网 0.0.0.0 / 本机 127.0.0.1）"
  echo -e "  ${GREEN}9.${PLAIN} 配置域名自动 HTTPS 证书（ACME / 关闭）"
  echo -e " ${GREEN}10.${PLAIN} 紧急关闭两步验证（2FA）"
  echo -e " ${GREEN}11.${PLAIN} 生成一组新的 VLESS-REALITY 密钥对"
  echo -e " ${GREEN}12.${PLAIN} 立即备份配置数据"
  echo -e " ${GREEN}13.${PLAIN} 一键更新 X-Vault 到最新版本"
  echo -e " ${GREEN}14.${PLAIN} 卸载 X-Vault"
  echo -e "  ${GREEN}0.${PLAIN} 退出菜单"
  echo -e "${CYAN}==================================================${PLAIN}"
  echo -n "请输入数字选项 [0-14]: "
}

while true; do
  show_menu
  read -r choice </dev/tty || exit 0
  echo
  case "${choice}" in
    1)
      systemctl status x-vault --no-pager -n 5 || true
      echo
      x-vault status --data-dir "${DATA_DIR}"
      pause
      ;;
    2)
      systemctl start x-vault && echo -e "${GREEN}已启动 X-Vault${PLAIN}"
      pause
      ;;
    3)
      systemctl stop x-vault && echo -e "${YELLOW}已停止 X-Vault${PLAIN}"
      pause
      ;;
    4)
      systemctl restart x-vault && echo -e "${GREEN}已重启 X-Vault${PLAIN}"
      pause
      ;;
    5)
      read -r -p "新管理员账号（留空保持不变）: " u </dev/tty || true
      read -r -p "新管理员密码（留空随机生成 16 位）: " p </dev/tty || true
      if [[ -n "${u}" && -n "${p}" ]]; then
        x-vault reset-password "${u}" "${p}" --data-dir "${DATA_DIR}"
      elif [[ -n "${p}" ]]; then
        x-vault reset-password "${p}" --data-dir "${DATA_DIR}"
      else
        x-vault reset-password --data-dir "${DATA_DIR}"
      fi
      systemctl restart x-vault
      pause
      ;;
    6)
      read -r -p "请输入新的面板端口 [1-65535]: " port </dev/tty || true
      if [[ -n "${port}" ]]; then
        x-vault set-port "${port}" --data-dir "${DATA_DIR}"
        systemctl restart x-vault
      fi
      pause
      ;;
    7)
      read -r -p "请输入新的访问路径（如 / 或 /my-panel）: " path </dev/tty || true
      if [[ -n "${path}" ]]; then
        x-vault set-path "${path}" --data-dir "${DATA_DIR}"
        systemctl restart x-vault
      fi
      pause
      ;;
    8)
      echo "  [1] 公网直接访问 (0.0.0.0)"
      echo "  [2] 仅本机监听   (127.0.0.1 + SSH 隧道)"
      read -r -p "请选择 [1/2]: " lm </dev/tty || true
      if [[ "${lm}" == "2" ]]; then
        x-vault set-listen 127.0.0.1 --data-dir "${DATA_DIR}"
      else
        x-vault set-listen 0.0.0.0 --data-dir "${DATA_DIR}"
      fi
      systemctl restart x-vault
      pause
      ;;
    9)
      echo "  [1] 绑定域名开启自动 HTTPS 证书（需 CF 灰云仅 DNS + 放行 80 端口）"
      echo "  [2] 关闭面板 HTTPS（切回 HTTP）"
      read -r -p "请选择 [1/2]: " tm </dev/tty || true
      if [[ "${tm}" == "1" ]]; then
        read -r -p "请输入已解析到本机 IP 的子域名（如 panel.example.com）: " dom </dev/tty || true
        if [[ -n "${dom}" ]]; then
          x-vault set-tls "${dom}" --data-dir "${DATA_DIR}"
          systemctl restart x-vault
        fi
      elif [[ "${tm}" == "2" ]]; then
        x-vault set-tls off --data-dir "${DATA_DIR}"
        systemctl restart x-vault
      fi
      pause
      ;;
    10)
      x-vault disable-2fa --data-dir "${DATA_DIR}"
      systemctl restart x-vault
      pause
      ;;
    11)
      x-vault gen-reality
      pause
      ;;
    12)
      x-vault backup --data-dir "${DATA_DIR}"
      pause
      ;;
    13)
      bash <(curl -Ls "https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh")
      exit 0
      ;;
    14)
      read -r -p "确定卸载 X-Vault 吗？[y/N]: " yn </dev/tty || true
      if [[ "${yn}" =~ ^[Yy]$ ]]; then
        bash <(curl -Ls "https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh") uninstall
        exit 0
      fi
      pause
      ;;
    0)
      exit 0
      ;;
    *)
      echo -e "${YELLOW}无效选项，请输入 0 到 14 之间的数字${PLAIN}"
      sleep 1
      ;;
  esac
done
MENU_EOF
  chmod 0755 "${MENU_PATH}"
}

configure_after_install() {
  local pub_ip="$1"
  local init_args=(--data-dir "${DATA_DIR}" --host "${pub_ip}" --xray-bin "${INSTALL_DIR}/bin/xray")

  if [[ -r /dev/tty ]]; then
    echo
    echo "================ 初始化向导（数字选择） ================"
    echo "  [1] 自定义设置账号、密码、端口、路径与 HTTPS（推荐）"
    echo "  [2] 全部使用安全默认（随机端口、随机密码、仅本机监听）"
    local setup_mode=""
    read -r -p "请选择 [1/2，默认 1]: " setup_mode </dev/tty || true

    if [[ "${setup_mode}" != "2" ]]; then
      local custom_user="" custom_pass="" custom_port="" custom_path="" listen_choice="" tls_choice="" tls_domain=""

      read -r -p "  1. 管理员账号（直接回车默认 admin）: " custom_user </dev/tty || true
      read -r -p "  2. 管理员密码（直接回车自动生成 16 位随机强密码）: " custom_pass </dev/tty || true
      read -r -p "  3. 面板访问端口（1-65535，直接回车随机生成）: " custom_port </dev/tty || true
      read -r -p "  4. 访问路径（如 / 或 /my-panel，直接回车保留随机隐藏路径）: " custom_path </dev/tty || true

      echo "  5. 面板监听方式："
      echo "     [1] 公网直接访问 (0.0.0.0，浏览器直接打开，建议进面板开 2FA)"
      echo "     [2] 仅本机监听   (127.0.0.1，SSH 隧道访问，公网扫不到)"
      read -r -p "  请选择 [1/2，默认 1]: " listen_choice </dev/tty || true

      if [[ "${listen_choice}" == "2" ]]; then
        init_args+=(--listen "127.0.0.1")
      else
        init_args+=(--listen "0.0.0.0")
        echo "  6. 面板自动 HTTPS 证书（Let's Encrypt ACME）："
        echo "     [1] 暂不开启（直接 HTTP 访问）"
        echo "     [2] 绑定子域名自动签发与续期（需 Cloudflare 灰云仅 DNS + 放行 80 端口）"
        read -r -p "  请选择 [1/2，默认 1]: " tls_choice </dev/tty || true
        if [[ "${tls_choice}" == "2" ]]; then
          read -r -p "  请输入子域名（如 panel.example.com）: " tls_domain </dev/tty || true
          if [[ -n "${tls_domain}" ]]; then
            init_args+=(--tls-mode "autocert" --tls-domain "${tls_domain}")
          fi
        fi
      fi

      [[ -n "${custom_user}" ]] && init_args+=(--user "${custom_user}")
      [[ -n "${custom_pass}" ]] && init_args+=(--password "${custom_pass}")
      [[ -n "${custom_port}" ]] && init_args+=(--port "${custom_port}")
      [[ -n "${custom_path}" ]] && init_args+=(--path "${custom_path}")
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
  install_menu_script

  local pub_ip
  pub_ip="$(detect_public_ip)"
  configure_after_install "${pub_ip}"

  systemctl restart x-vault
  info "x-vault 服务已启动！随时输入 xv 即可打开数字运维菜单。"
}

main "$@"
