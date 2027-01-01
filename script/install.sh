#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
plain='\033[0m'

cur_dir=$(pwd)

# check root
[[ $EUID -ne 0 ]] && echo -e "${red}错误：${plain} 必须使用root用户运行此脚本！\n" && exit 1

# check os (优先标准 /etc/os-release，再回退 /etc/issue 与 /proc/version，兼容全发行版)
release=""
if [[ -f /etc/os-release ]]; then
    . /etc/os-release 2>/dev/null || true
    _os_id="$(echo "${ID:-} ${ID_LIKE:-}" | tr '[:upper:]' '[:lower:]')"
    if [[ "$_os_id" == *alpine* ]]; then
        release="alpine"
    elif [[ "$_os_id" == *ubuntu* ]]; then
        release="ubuntu"
    elif [[ "$_os_id" == *debian* ]]; then
        release="debian"
    elif [[ "$_os_id" == *centos* || "$_os_id" == *rhel* || "$_os_id" == *rocky* || "$_os_id" == *almalinux* || "$_os_id" == *fedora* || "$_os_id" == *ol* || "$_os_id" == *amzn* ]]; then
        release="centos"
    elif [[ "$_os_id" == *arch* || "$_os_id" == *manjaro* ]]; then
        release="arch"
    fi
fi
if [[ -z "$release" ]]; then
    if [[ -f /etc/redhat-release ]]; then
        release="centos"
    elif [[ -f /etc/alpine-release ]] || grep -Eqi "alpine" /etc/issue 2>/dev/null; then
        release="alpine"
    elif grep -Eqi "ubuntu" /etc/issue /proc/version 2>/dev/null; then
        release="ubuntu"
    elif grep -Eqi "debian" /etc/issue /proc/version 2>/dev/null; then
        release="debian"
    elif grep -Eqi "centos|red hat|redhat|rocky|alma|oracle linux" /etc/issue /proc/version 2>/dev/null; then
        release="centos"
    elif grep -Eqi "arch" /etc/issue /proc/version 2>/dev/null; then
        release="arch"
    else
        echo -e "${red}未检测到系统版本，请联系脚本作者！${plain}\n" && exit 1
    fi
fi

# 统一兼容下载辅助函数（自动识别 curl 或 wget）
dl_to_file() {
    local url="$1"
    local out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL --retry 2 --connect-timeout 15 "$url" -o "$out" && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -qO "$out" --timeout=15 "$url" && return 0
    fi
    return 1
}
dl_to_stdout() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 "$url" 2>/dev/null && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -qO- --timeout=15 "$url" 2>/dev/null && return 0
    fi
    return 1
}

########################
# 参数解析
########################
VERSION_ARG=""
API_HOST_ARG=""
NODE_ID_ARG=""
API_KEY_ARG=""
PANEL_ARG=""
CODE_ARG=""

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --api-host)
                API_HOST_ARG="$2"; shift 2 ;;
            --node-id)
                NODE_ID_ARG="$2"; shift 2 ;;
            --api-key)
                API_KEY_ARG="$2"; shift 2 ;;
            --panel)
                PANEL_ARG="$2"; shift 2 ;;
            --code)
                CODE_ARG="$2"; shift 2 ;;
            -h|--help)
                echo "用法: $0 [版本号] [--api-host URL] [--node-id ID] [--api-key KEY]"
                echo "      $0 [版本号] --panel 面板地址 --code 接入码    （节点机模式，命令由 Gvboard 面板生成）"
                exit 0 ;;
            --*)
                echo "未知参数: $1"; exit 1 ;;
            *)
                # 兼容第一个位置参数作为版本号
                if [[ -z "$VERSION_ARG" ]]; then
                    VERSION_ARG="$1"; shift
                else
                    shift
                fi ;;
        esac
    done
    if [[ -n "$PANEL_ARG" || -n "$CODE_ARG" ]] && [[ -z "$PANEL_ARG" || -z "$CODE_ARG" ]]; then
        echo "--panel 与 --code 必须同时提供"; exit 1
    fi
}

arch=$(uname -m)

if [[ $arch == "x86_64" || $arch == "x64" || $arch == "amd64" ]]; then
    arch="64"
elif [[ $arch == "aarch64" || $arch == "arm64" ]]; then
    arch="arm64-v8a"
elif [[ $arch == "s390x" ]]; then
    arch="s390x"
else
    arch="64"
    echo -e "${red}检测架构失败，使用默认架构: ${arch}${plain}"
fi

if [ "$(getconf WORD_BIT)" != '32' ] && [ "$(getconf LONG_BIT)" != '64' ] ; then
    echo "本软件不支持 32 位系统(x86)，请使用 64 位系统(x86_64)，如果检测有误，请联系作者"
    exit 2
fi

# os version (仅提取纯数字主版本号，防止滚动发行版或精简镜像解析报错)
os_version=""
if [[ -f /etc/os-release ]]; then
    os_version=$(grep -E '^VERSION_ID=' /etc/os-release 2>/dev/null | head -n 1 | cut -d= -f2 | tr -d '"' | grep -oE '^[0-9]+' || true)
fi
if [[ -z "$os_version" && -f /etc/lsb-release ]]; then
    os_version=$(grep -E '^DISTRIB_RELEASE=' /etc/lsb-release 2>/dev/null | head -n 1 | cut -d= -f2 | tr -d '"' | grep -oE '^[0-9]+' || true)
fi

if [[ -n "$os_version" && "$os_version" =~ ^[0-9]+$ ]]; then
    if [[ x"${release}" == x"centos" ]]; then
        if [[ ${os_version} -le 6 ]]; then
            echo -e "${red}请使用 CentOS 7 或更高版本的系统！${plain}\n" && exit 1
        fi
        if [[ ${os_version} -eq 7 ]]; then
            echo -e "${red}注意： CentOS 7 无法使用hysteria1/2协议！${plain}\n"
        fi
    elif [[ x"${release}" == x"ubuntu" ]]; then
        if [[ ${os_version} -lt 16 ]]; then
            echo -e "${red}请使用 Ubuntu 16 或更高版本的系统！${plain}\n" && exit 1
        fi
    elif [[ x"${release}" == x"debian" ]]; then
        if [[ ${os_version} -lt 8 ]]; then
            echo -e "${red}请使用 Debian 8 或更高版本的系统！${plain}\n" && exit 1
        fi
    fi
fi

install_base() {
    # 优化版本：批量检查和安装包，减少系统调用
    need_install_apt() {
        local packages=("$@")
        local missing=()
        
        # 批量检查已安装的包
        local installed_list=$(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort)
        
        for p in "${packages[@]}"; do
            if ! echo "$installed_list" | grep -q "^${p}$"; then
                missing+=("$p")
            fi
        done
        
        if [[ ${#missing[@]} -gt 0 ]]; then
            echo "安装缺失的包: ${missing[*]}"
            apt-get update -y >/dev/null 2>&1
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}" >/dev/null 2>&1
        fi
    }

    need_install_yum() {
        local packages=("$@")
        local missing=()
        
        # 批量检查已安装的包
        local installed_list=$(rpm -qa --qf '%{NAME}\n' 2>/dev/null | sort)
        
        for p in "${packages[@]}"; do
            if ! echo "$installed_list" | grep -q "^${p}$"; then
                missing+=("$p")
            fi
        done
        
        if [[ ${#missing[@]} -gt 0 ]]; then
            echo "安装缺失的包: ${missing[*]}"
            yum install -y "${missing[@]}" >/dev/null 2>&1
        fi
    }

    need_install_apk() {
        local packages=("$@")
        local missing=()
        
        # 批量检查已安装的包
        local installed_list=$(apk info 2>/dev/null | sort)
        
        for p in "${packages[@]}"; do
            if ! echo "$installed_list" | grep -q "^${p}$"; then
                missing+=("$p")
            fi
        done
        
        if [[ ${#missing[@]} -gt 0 ]]; then
            echo "安装缺失的包: ${missing[*]}"
            apk add --no-cache "${missing[@]}" >/dev/null 2>&1
        fi
    }

    # 一次性安装所有必需的包
    if [[ x"${release}" == x"centos" ]]; then
        # 检查并安装 epel-release
        if ! rpm -q epel-release >/dev/null 2>&1; then
            echo "安装 EPEL 源..."
            yum install -y epel-release >/dev/null 2>&1
        fi
        need_install_yum wget curl unzip tar cronie socat ca-certificates pv nftables
        update-ca-trust force-enable >/dev/null 2>&1 || true
    elif [[ x"${release}" == x"alpine" ]]; then
        need_install_apk wget curl unzip tar socat ca-certificates pv nftables
        update-ca-certificates >/dev/null 2>&1 || true
    elif [[ x"${release}" == x"debian" ]]; then
        need_install_apt wget curl unzip tar cron socat ca-certificates pv nftables
        update-ca-certificates >/dev/null 2>&1 || true
    elif [[ x"${release}" == x"ubuntu" ]]; then
        need_install_apt wget curl unzip tar cron socat ca-certificates pv nftables
        update-ca-certificates >/dev/null 2>&1 || true
    elif [[ x"${release}" == x"arch" ]]; then
        echo "更新包数据库..."
        pacman -Sy --noconfirm >/dev/null 2>&1
        # --needed 会跳过已安装的包，非常高效
        echo "安装必需的包..."
        pacman -S --noconfirm --needed wget curl unzip tar cronie socat ca-certificates pv >/dev/null 2>&1
    fi
}

# 0: running, 1: not running, 2: not installed
check_status() {
    if [[ ! -f /usr/local/v2node/v2node ]]; then
        return 2
    fi
    if [[ x"${release}" == x"alpine" ]]; then
        temp=$(service v2node status | awk '{print $3}')
        if [[ x"${temp}" == x"started" ]]; then
            return 0
        else
            return 1
        fi
    else
        temp=$(systemctl status v2node | grep Active | awk '{print $3}' | cut -d "(" -f2 | cut -d ")" -f1)
        if [[ x"${temp}" == x"running" ]]; then
            return 0
        else
            return 1
        fi
    fi
}

generate_v2node_config() {
        local api_host="$1"
        local node_id="$2"
        local api_key="$3"

        mkdir -p /etc/v2node >/dev/null 2>&1
        cat > /etc/v2node/config.json <<EOF
{
    "Log": {
        "Level": "warning",
        "Output": "",
        "Access": "none"
    },
    "Nodes": [
        {
            "ApiHost": "${api_host}",
            "NodeID": ${node_id},
            "ApiKey": "${api_key}",
            "Timeout": 15
        }
    ]
}
EOF
        echo -e "${green}V2node 配置文件生成完成,正在重新启动服务${plain}"
        if [[ x"${release}" == x"alpine" ]]; then
            service v2node restart
        else
            systemctl restart v2node
        fi
        sleep 2
        check_status
        echo -e ""
        if [[ $? == 0 ]]; then
            echo -e "${green}v2node 重启成功${plain}"
        else
            echo -e "${red}v2node 可能启动失败，请使用 v2node log 查看日志信息${plain}"
        fi
}

install_v2node() {
    local version_param="$1"
    local tmp_dir="/tmp/v2node_install_$$"
    rm -rf "$tmp_dir"
    mkdir -p "$tmp_dir"

    if [[ -z "$version_param" ]] ; then
        last_version=$(dl_to_stdout "https://api.github.com/repos/xcxcaoe/xc-v2node/releases" | grep '"tag_name":' | grep '\-gvboard' | sed -E 's/.*"([^"]+)".*/\1/' | sort -V | tail -n 1 || true)
        if [[ -z "$last_version" ]] && command -v curl >/dev/null 2>&1; then
            last_version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/xcxcaoe/xc-v2node/releases/latest" 2>/dev/null | awk -F/ '{print $NF}' | grep '\-gvboard' || true)
        fi
        if [[ -z "$last_version" ]]; then
            last_version="v0.4.9-gvboard.5-xc19"
        fi
        echo -e "${green}检测到最新 xc-v2node 版本：${last_version}，开始安装...${plain}"
        url="https://github.com/xcxcaoe/xc-v2node/releases/download/${last_version}/v2node-linux-${arch}.zip"
        if ! dl_to_file "$url" "${tmp_dir}/v2node-linux.zip"; then
            rm -rf "$tmp_dir"
            echo -e "${red}下载 v2node 失败，请确保你的服务器能够访问 GitHub（原有安装未被改动）${plain}"
            exit 1
        fi
    else
        last_version="v${version_param#v}"
        url="https://github.com/xcxcaoe/xc-v2node/releases/download/${last_version}/v2node-linux-${arch}.zip"
        if ! dl_to_file "$url" "${tmp_dir}/v2node-linux.zip"; then
            rm -rf "$tmp_dir"
            echo -e "${red}下载 v2node $1 失败，请确保此版本存在（原有安装未被改动）${plain}"
            exit 1
        fi
    fi

    if ! unzip -oq "${tmp_dir}/v2node-linux.zip" -d "$tmp_dir" || [[ ! -s "${tmp_dir}/v2node" ]]; then
        rm -rf "$tmp_dir"
        echo -e "${red}解压 v2node 安装包失败或程序文件损坏，已中止安装（原有安装未被改动）${plain}"
        exit 1
    fi
    rm -f "${tmp_dir}/v2node-linux.zip"
    chmod +x "${tmp_dir}/v2node"

    # 若存在早期历史临时并行服务 v2node-pq.service，先停用清理以防抢占端口
    if [[ x"${release}" != x"alpine" ]] && systemctl list-unit-files 2>/dev/null | grep -q '^v2node-pq\.service'; then
        echo -e "${yellow}检测到历史临时服务 v2node-pq.service，正在停用避免端口冲突...${plain}"
        systemctl stop v2node-pq 2>/dev/null || true
        systemctl disable v2node-pq 2>/dev/null || true
        rm -f /etc/systemd/system/v2node-pq.service
        systemctl daemon-reload 2>/dev/null || true
    fi

    # 下载解压验证成功后再停服并原子替换标准目录 /usr/local/v2node/
    if [[ x"${release}" == x"alpine" ]]; then
        service v2node stop >/dev/null 2>&1 || true
    else
        systemctl stop v2node >/dev/null 2>&1 || true
    fi
    rm -rf /usr/local/v2node
    mkdir -p /usr/local/v2node
    cp -a "${tmp_dir}/." /usr/local/v2node/
    rm -rf "$tmp_dir"
    cd /usr/local/v2node/
    chmod +x /usr/local/v2node/v2node
    mkdir -p /etc/v2node/
    [[ -f /usr/local/v2node/geoip.dat ]] && cp -f /usr/local/v2node/geoip.dat /etc/v2node/
    [[ -f /usr/local/v2node/geosite.dat ]] && cp -f /usr/local/v2node/geosite.dat /etc/v2node/
    if [[ x"${release}" == x"alpine" ]]; then
        rm /etc/init.d/v2node -f
        cat <<EOF > /etc/init.d/v2node
#!/sbin/openrc-run

name="v2node"
description="v2node"

command="/usr/local/v2node/v2node"
command_args="server"
command_user="root"

pidfile="/run/v2node.pid"
command_background="yes"

depend() {
        need net
}
EOF
        chmod +x /etc/init.d/v2node
        rc-update add v2node default
        echo -e "${green}v2node ${last_version}${plain} 安装完成，已设置开机自启"
    else
        rm /etc/systemd/system/v2node.service -f
        cat <<EOF > /etc/systemd/system/v2node.service
[Unit]
Description=v2node Service
After=network.target nss-lookup.target
Wants=network.target

[Service]
User=root
Group=root
Type=simple
LimitAS=infinity
LimitRSS=infinity
LimitCORE=infinity
LimitNOFILE=1048576
TasksMax=8192
OOMScoreAdjust=-500
WorkingDirectory=/usr/local/v2node/
ExecStart=/usr/local/v2node/v2node server
Restart=always
RestartSec=3
TimeoutStopSec=12
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl stop v2node
        systemctl enable v2node
        echo -e "${green}v2node ${last_version}${plain} 安装完成，已设置开机自启"
    fi

    if [[ -n "$PANEL_ARG" ]]; then
        # 节点机模式：用接入码换取本机凭据（/etc/v2node/machines/，每个面板一份），节点配置由面板下发；
        # 同一面板替换原凭据，其它面板的凭据保留，/etc/v2node/config.json 中的节点同时运行
        if ! /usr/local/v2node/v2node enroll --panel "$PANEL_ARG" --code "$CODE_ARG"; then
            echo -e "${red}接入面板失败，请在面板重新生成安装命令后再试${plain}"
            exit 1
        fi
        if [[ x"${release}" == x"alpine" ]]; then
            service v2node restart
        else
            systemctl restart v2node
        fi
        sleep 4
        check_status
        if [[ $? == 0 ]]; then
            echo -e "${green}v2node 已以节点机模式启动，节点配置由面板下发（已接入的其它面板保持不变，v2node unenroll 可查看或移除）${plain}"
            if command -v journalctl >/dev/null 2>&1; then
                _err_lines=$(journalctl -u v2node --since "30 seconds ago" --no-pager 2>/dev/null | grep -E "未启动|address already in use|bind:" | tail -n 5 || true)
                if [[ -n "$_err_lines" ]]; then
                    echo -e "${red}⚠ 检测到节点启动异常（端口冲突或配置错误），请立即检查：${plain}"
                    echo -e "${yellow}${_err_lines}${plain}"
                    echo -e "${yellow}可运行 ss -tulnp 查看本机占用端口进程，或查看 v2node log 获取详情${plain}"
                fi
            fi
        else
            echo -e "${red}v2node 可能启动失败，请使用 v2node log 查看日志信息${plain}"
        fi
        first_install=false
    elif [[ ! -f /etc/v2node/config.json ]]; then
        # 如果通过 CLI 传入了完整参数，则直接生成配置并跳过交互
        if [[ -n "$API_HOST_ARG" && -n "$NODE_ID_ARG" && -n "$API_KEY_ARG" ]]; then
            generate_v2node_config "$API_HOST_ARG" "$NODE_ID_ARG" "$API_KEY_ARG"
            echo -e "${green}已根据参数生成 /etc/v2node/config.json${plain}"
            first_install=false
        else
            cp config.json /etc/v2node/
            first_install=true
        fi
    else
        if [[ x"${release}" == x"alpine" ]]; then
            service v2node start
        else
            systemctl start v2node
        fi
        sleep 2
        check_status
        echo -e ""
        if [[ $? == 0 ]]; then
            echo -e "${green}v2node 重启成功${plain}"
        else
            echo -e "${red}v2node 可能启动失败，请使用 v2node log 查看日志信息${plain}"
        fi
        first_install=false
    fi


    local tmp_mgr="/tmp/v2node_mgr_$$.sh"
    if dl_to_stdout "https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/v2node.sh" | sed '1s/^\xef\xbb\xbf//;s/\r$//' > "$tmp_mgr" && [[ -s "$tmp_mgr" ]] && head -n 1 "$tmp_mgr" | grep -q '^#!'; then
        mv -f "$tmp_mgr" /usr/bin/v2node
        chmod +x /usr/bin/v2node
    else
        rm -f "$tmp_mgr"
        echo -e "${yellow}⚠ 下载管理脚本 /usr/bin/v2node 失败，保留现有脚本未覆盖（不影响 v2node 后台服务运行）${plain}"
    fi

    cd $cur_dir
    rm -f install.sh
    echo "------------------------------------------"
    echo -e "管理脚本使用方法: "
    echo "------------------------------------------"
    echo "v2node              - 显示管理菜单 (功能更多)"
    echo "v2node start        - 启动 v2node"
    echo "v2node stop         - 停止 v2node"
    echo "v2node restart      - 重启 v2node"
    echo "v2node status       - 查看 v2node 状态"
    echo "v2node enable       - 设置 v2node 开机自启"
    echo "v2node disable      - 取消 v2node 开机自启"
    echo "v2node log          - 查看 v2node 日志"
    echo "v2node generate     - 生成 v2node 配置文件"
    echo "v2node update       - 更新 v2node"
    echo "v2node update x.x.x - 更新 v2node 指定版本"
    echo "v2node install      - 安装 v2node"
    echo "v2node uninstall    - 卸载 v2node"
    echo "v2node version      - 查看 v2node 版本"
    echo "------------------------------------------"

    if [[ $first_install == true ]]; then
        read -rp "检测到你为第一次安装 v2node，是否自动生成 /etc/v2node/config.json？(y/n): " if_generate
        if [[ "$if_generate" =~ ^[Yy]$ ]]; then
            # 交互式收集参数，提供示例默认值
            read -rp "面板API地址[格式: https://example.com/]: " api_host
            api_host=${api_host:-https://example.com/}
            read -rp "节点ID: " node_id
            node_id=${node_id:-1}
            read -rp "节点通讯密钥: " api_key

            # 生成配置文件（覆盖可能从包中复制的模板）
            generate_v2node_config "$api_host" "$node_id" "$api_key"
        else
            echo "${green}已跳过自动生成配置。如需后续生成，可执行: v2node generate${plain}"
        fi
    fi
}

parse_args "$@"
echo -e "${green}开始安装${plain}"
install_base
install_v2node "$VERSION_ARG"
