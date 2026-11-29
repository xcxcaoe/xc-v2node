#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
plain='\033[0m'

cur_dir=$(pwd)

# check root
[[ $EUID -ne 0 ]] && echo -e "${red}閿欒锛?{plain} 蹇呴』浣跨敤root鐢ㄦ埛杩愯姝よ剼鏈紒\n" && exit 1

# check os
if [[ -f /etc/redhat-release ]]; then
    release="centos"
elif cat /etc/issue | grep -Eqi "alpine"; then
    release="alpine"
elif cat /etc/issue | grep -Eqi "debian"; then
    release="debian"
elif cat /etc/issue | grep -Eqi "ubuntu"; then
    release="ubuntu"
elif cat /etc/issue | grep -Eqi "centos|red hat|redhat|rocky|alma|oracle linux"; then
    release="centos"
elif cat /proc/version | grep -Eqi "debian"; then
    release="debian"
elif cat /proc/version | grep -Eqi "ubuntu"; then
    release="ubuntu"
elif cat /proc/version | grep -Eqi "centos|red hat|redhat|rocky|alma|oracle linux"; then
    release="centos"
elif cat /proc/version | grep -Eqi "arch"; then
    release="arch"
else
    echo -e "${red}鏈娴嬪埌绯荤粺鐗堟湰锛岃鑱旂郴鑴氭湰浣滆€咃紒${plain}\n" && exit 1
fi

arch=$(uname -m)

if [[ $arch == "x86_64" || $arch == "x64" || $arch == "amd64" ]]; then
    arch="64"
elif [[ $arch == "aarch64" || $arch == "arm64" ]]; then
    arch="arm64-v8a"
elif [[ $arch == "s390x" ]]; then
    arch="s390x"
else
    arch="64"
    echo -e "${red}妫€娴嬫灦鏋勫け璐ワ紝浣跨敤榛樿鏋舵瀯: ${arch}${plain}"
fi

if [ "$(getconf WORD_BIT)" != '32' ] && [ "$(getconf LONG_BIT)" != '64' ] ; then
    echo "鏈蒋浠朵笉鏀寔 32 浣嶇郴缁?x86)锛岃浣跨敤 64 浣嶇郴缁?x86_64)锛屽鏋滄娴嬫湁璇紝璇疯仈绯讳綔鑰?
    exit 2
fi

# os version
if [[ -f /etc/os-release ]]; then
    os_version=$(awk -F'[= ."]' '/VERSION_ID/{print $3}' /etc/os-release)
fi
if [[ -z "$os_version" && -f /etc/lsb-release ]]; then
    os_version=$(awk -F'[= ."]+' '/DISTRIB_RELEASE/{print $2}' /etc/lsb-release)
fi

if [[ x"${release}" == x"centos" ]]; then
    if [[ ${os_version} -le 6 ]]; then
        echo -e "${red}璇蜂娇鐢?CentOS 7 鎴栨洿楂樼増鏈殑绯荤粺锛?{plain}\n" && exit 1
    fi
    if [[ ${os_version} -eq 7 ]]; then
        echo -e "${red}娉ㄦ剰锛?CentOS 7 鏃犳硶浣跨敤hysteria1/2鍗忚锛?{plain}\n"
    fi
elif [[ x"${release}" == x"ubuntu" ]]; then
    if [[ ${os_version} -lt 16 ]]; then
        echo -e "${red}璇蜂娇鐢?Ubuntu 16 鎴栨洿楂樼増鏈殑绯荤粺锛?{plain}\n" && exit 1
    fi
elif [[ x"${release}" == x"debian" ]]; then
    if [[ ${os_version} -lt 8 ]]; then
        echo -e "${red}璇蜂娇鐢?Debian 8 鎴栨洿楂樼増鏈殑绯荤粺锛?{plain}\n" && exit 1
    fi
fi

confirm() {
    if [[ $# > 1 ]]; then
        echo && read -rp "$1 [榛樿$2]: " temp
        if [[ x"${temp}" == x"" ]]; then
            temp=$2
        fi
    else
        read -rp "$1 [y/n]: " temp
    fi
    if [[ x"${temp}" == x"y" || x"${temp}" == x"Y" ]]; then
        return 0
    else
        return 1
    fi
}

confirm_restart() {
    confirm "鏄惁閲嶅惎v2node" "y"
    if [[ $? == 0 ]]; then
        restart
    else
        show_menu
    fi
}

before_show_menu() {
    echo && echo -n -e "${yellow}鎸夊洖杞﹁繑鍥炰富鑿滃崟: ${plain}" && read temp
    show_menu
}

install() {
    bash <(curl -Ls https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/install.sh)
    if [[ $? == 0 ]]; then
        if [[ $# == 0 ]]; then
            start
        else
            start 0
        fi
    fi
}

update() {
    if [[ $# == 0 ]]; then
        echo && echo -n -e "杈撳叆鎸囧畾鐗堟湰(榛樿鏈€鏂扮増): " && read version
    else
        version=$2
    fi
    bash <(curl -Ls https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/install.sh) $version
    if [[ $? == 0 ]]; then
        echo -e "${green}鏇存柊瀹屾垚锛屽凡鑷姩閲嶅惎 v2node锛岃浣跨敤 v2node log 鏌ョ湅杩愯鏃ュ織${plain}"
        exit
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

config() {
    echo "v2node鍦ㄤ慨鏀归厤缃悗浼氳嚜鍔ㄥ皾璇曢噸鍚?
    vi /etc/v2node/config.json
    sleep 2
    restart
    check_status
    case $? in
        0)
            echo -e "v2node鐘舵€? ${green}宸茶繍琛?{plain}"
            ;;
        1)
            echo -e "妫€娴嬪埌鎮ㄦ湭鍚姩v2node鎴杤2node鑷姩閲嶅惎澶辫触锛屾槸鍚︽煡鐪嬫棩蹇楋紵[Y/n]" && echo
            read -e -rp "(榛樿: y):" yn
            [[ -z ${yn} ]] && yn="y"
            if [[ ${yn} == [Yy] ]]; then
               show_log
            fi
            ;;
        2)
            echo -e "v2node鐘舵€? ${red}鏈畨瑁?{plain}"
    esac
}

uninstall() {
    confirm "纭畾瑕佸嵏杞?v2node 鍚?" "n"
    if [[ $? != 0 ]]; then
        if [[ $# == 0 ]]; then
            show_menu
        fi
        return 0
    fi
    if [[ x"${release}" == x"alpine" ]]; then
        service v2node stop
        rc-update del v2node
        rm /etc/init.d/v2node -f
    else
        systemctl stop v2node
        systemctl disable v2node
        rm /etc/systemd/system/v2node.service -f
        systemctl daemon-reload
        systemctl reset-failed
    fi
    rm /etc/v2node/ -rf
    rm /usr/local/v2node/ -rf

    echo ""
    echo -e "鍗歌浇鎴愬姛锛屽鏋滀綘鎯冲垹闄ゆ鑴氭湰锛屽垯閫€鍑鸿剼鏈悗杩愯 ${green}rm /usr/bin/v2node -f${plain} 杩涜鍒犻櫎"
    echo ""

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

start() {
    check_status
    if [[ $? == 0 ]]; then
        echo ""
        echo -e "${green}v2node宸茶繍琛岋紝鏃犻渶鍐嶆鍚姩锛屽闇€閲嶅惎璇烽€夋嫨閲嶅惎${plain}"
    else
        if [[ x"${release}" == x"alpine" ]]; then
            service v2node start
        else
            systemctl start v2node
        fi
        sleep 2
        check_status
        if [[ $? == 0 ]]; then
            echo -e "${green}v2node 鍚姩鎴愬姛锛岃浣跨敤 v2node log 鏌ョ湅杩愯鏃ュ織${plain}"
        else
            echo -e "${red}v2node鍙兘鍚姩澶辫触锛岃绋嶅悗浣跨敤 v2node log 鏌ョ湅鏃ュ織淇℃伅${plain}"
        fi
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

stop() {
    if [[ x"${release}" == x"alpine" ]]; then
        service v2node stop
    else
        systemctl stop v2node
    fi
    sleep 2
    check_status
    if [[ $? == 1 ]]; then
        echo -e "${green}v2node 鍋滄鎴愬姛${plain}"
    else
        echo -e "${red}v2node鍋滄澶辫触锛屽彲鑳芥槸鍥犱负鍋滄鏃堕棿瓒呰繃浜嗕袱绉掞紝璇风◢鍚庢煡鐪嬫棩蹇椾俊鎭?{plain}"
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

restart() {
    if [[ x"${release}" == x"alpine" ]]; then
        service v2node restart
    else
        systemctl restart v2node
    fi
    sleep 2
    check_status
    if [[ $? == 0 ]]; then
        echo -e "${green}v2node 閲嶅惎鎴愬姛锛岃浣跨敤 v2node log 鏌ョ湅杩愯鏃ュ織${plain}"
    else
        echo -e "${red}v2node鍙兘鍚姩澶辫触锛岃绋嶅悗浣跨敤 v2node log 鏌ョ湅鏃ュ織淇℃伅${plain}"
    fi
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

status() {
    if [[ x"${release}" == x"alpine" ]]; then
        service v2node status
    else
        systemctl status v2node --no-pager -l
    fi
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

enable() {
    if [[ x"${release}" == x"alpine" ]]; then
        rc-update add v2node
    else
        systemctl enable v2node
    fi
    if [[ $? == 0 ]]; then
        echo -e "${green}v2node 璁剧疆寮€鏈鸿嚜鍚垚鍔?{plain}"
    else
        echo -e "${red}v2node 璁剧疆寮€鏈鸿嚜鍚け璐?{plain}"
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

disable() {
    if [[ x"${release}" == x"alpine" ]]; then
        rc-update del v2node
    else
        systemctl disable v2node
    fi
    if [[ $? == 0 ]]; then
        echo -e "${green}v2node 鍙栨秷寮€鏈鸿嚜鍚垚鍔?{plain}"
    else
        echo -e "${red}v2node 鍙栨秷寮€鏈鸿嚜鍚け璐?{plain}"
    fi

    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

show_log() {
    if [[ x"${release}" == x"alpine" ]]; then
        echo -e "${red}alpine绯荤粺鏆備笉鏀寔鏃ュ織鏌ョ湅${plain}\n" && exit 1
    else
        journalctl -u v2node.service -e --no-pager -f
    fi
    if [[ $# == 0 ]]; then
        before_show_menu
    fi
}

update_shell() {
    wget -O /usr/bin/v2node -N --no-check-certificate https://raw.githubusercontent.com/xcxcaoe/xc-v2node/gvboard/script/v2node.sh
    if [[ $? != 0 ]]; then
        echo ""
        echo -e "${red}涓嬭浇鑴氭湰澶辫触锛岃妫€鏌ユ湰鏈鸿兘鍚﹁繛鎺?Github${plain}"
        before_show_menu
    else
        chmod +x /usr/bin/v2node
        echo -e "${green}鍗囩骇鑴氭湰鎴愬姛锛岃閲嶆柊杩愯鑴氭湰${plain}" && exit 0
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

check_enabled() {
    if [[ x"${release}" == x"alpine" ]]; then
        temp=$(rc-update show | grep v2node)
        if [[ x"${temp}" == x"" ]]; then
            return 1
        else
            return 0
        fi
    else
        temp=$(systemctl is-enabled v2node)
        if [[ x"${temp}" == x"enabled" ]]; then
            return 0
        else
            return 1;
        fi
    fi
}

check_uninstall() {
    check_status
    if [[ $? != 2 ]]; then
        echo ""
        echo -e "${red}v2node宸插畨瑁咃紝璇蜂笉瑕侀噸澶嶅畨瑁?{plain}"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 1
    else
        return 0
    fi
}

check_install() {
    check_status
    if [[ $? == 2 ]]; then
        echo ""
        echo -e "${red}璇峰厛瀹夎v2node${plain}"
        if [[ $# == 0 ]]; then
            before_show_menu
        fi
        return 1
    else
        return 0
    fi
}

show_status() {
    check_status
    case $? in
        0)
            echo -e "v2node鐘舵€? ${green}宸茶繍琛?{plain}"
            show_enable_status
            ;;
        1)
            echo -e "v2node鐘舵€? ${yellow}鏈繍琛?{plain}"
            show_enable_status
            ;;
        2)
            echo -e "v2node鐘舵€? ${red}鏈畨瑁?{plain}"
    esac
}

show_enable_status() {
    check_enabled
    if [[ $? == 0 ]]; then
        echo -e "鏄惁寮€鏈鸿嚜鍚? ${green}鏄?{plain}"
    else
        echo -e "鏄惁寮€鏈鸿嚜鍚? ${red}鍚?{plain}"
    fi
}

show_v2node_version() {
    echo -n "v2node 鐗堟湰锛?
    /usr/local/v2node/v2node version
    echo ""
    if [[ $# == 0 ]]; then
        before_show_menu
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
        echo -e "${green}V2node 閰嶇疆鏂囦欢鐢熸垚瀹屾垚,姝ｅ湪閲嶆柊鍚姩鏈嶅姟${plain}"
        if [[ x"${release}" == x"alpine" ]]; then
            service v2node restart
        else
            systemctl restart v2node
        fi
        sleep 2
        check_status
        echo -e ""
        if [[ $? == 0 ]]; then
            echo -e "${green}v2node 閲嶅惎鎴愬姛${plain}"
        else
            echo -e "${red}v2node 鍙兘鍚姩澶辫触锛岃浣跨敤 v2node log 鏌ョ湅鏃ュ織淇℃伅${plain}"
        fi
}


generate_config_file() {
    # 浜や簰寮忔敹闆嗗弬鏁帮紝鎻愪緵绀轰緥榛樿鍊?
    read -rp "闈㈡澘API鍦板潃[鏍煎紡: https://example.com/]: " api_host
    api_host=${api_host:-https://example.com/}
    read -rp "鑺傜偣ID: " node_id
    node_id=${node_id:-1}
    read -rp "鑺傜偣閫氳瀵嗛挜: " api_key

    # 鐢熸垚閰嶇疆鏂囦欢锛堣鐩栧彲鑳戒粠鍖呬腑澶嶅埗鐨勬ā鏉匡級
    generate_v2node_config "$api_host" "$node_id" "$api_key"
}

# 鏀惧紑闃茬伀澧欑鍙?
open_ports() {
    systemctl stop firewalld.service 2>/dev/null
    systemctl disable firewalld.service 2>/dev/null
    setenforce 0 2>/dev/null
    ufw disable 2>/dev/null
    iptables -P INPUT ACCEPT 2>/dev/null
    iptables -P FORWARD ACCEPT 2>/dev/null
    iptables -P OUTPUT ACCEPT 2>/dev/null
    iptables -t nat -F 2>/dev/null
    iptables -t mangle -F 2>/dev/null
    iptables -F 2>/dev/null
    iptables -X 2>/dev/null
    netfilter-persistent save 2>/dev/null
    echo -e "${green}鏀惧紑闃茬伀澧欑鍙ｆ垚鍔燂紒${plain}"
}

show_usage() {
    echo "v2node 绠＄悊鑴氭湰浣跨敤鏂规硶: "
    echo "------------------------------------------"
    echo "v2node              - 鏄剧ず绠＄悊鑿滃崟 (鍔熻兘鏇村)"
    echo "v2node start        - 鍚姩 v2node"
    echo "v2node stop         - 鍋滄 v2node"
    echo "v2node restart      - 閲嶅惎 v2node"
    echo "v2node status       - 鏌ョ湅 v2node 鐘舵€?
    echo "v2node enable       - 璁剧疆 v2node 寮€鏈鸿嚜鍚?
    echo "v2node disable      - 鍙栨秷 v2node 寮€鏈鸿嚜鍚?
    echo "v2node log          - 鏌ョ湅 v2node 鏃ュ織"
    echo "v2node x25519       - 鐢熸垚 x25519 瀵嗛挜"
    echo "v2node generate     - 鐢熸垚 v2node 閰嶇疆鏂囦欢"
    echo "v2node update       - 鏇存柊 v2node"
    echo "v2node update x.x.x - 瀹夎 v2node 鎸囧畾鐗堟湰"
    echo "v2node install      - 瀹夎 v2node"
    echo "v2node uninstall    - 鍗歌浇 v2node"
    echo "v2node version      - 鏌ョ湅 v2node 鐗堟湰"
    echo "------------------------------------------"
}

show_menu() {
    echo -e "
  ${green}v2node 鍚庣绠＄悊鑴氭湰锛?{plain}${red}涓嶉€傜敤浜巇ocker${plain}
--- https://github.com/xcxcadc/xc-v2node ---
  ${green}0.${plain} 淇敼閰嶇疆
鈥斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€?
  ${green}1.${plain} 瀹夎 v2node
  ${green}2.${plain} 鏇存柊 v2node
  ${green}3.${plain} 鍗歌浇 v2node
鈥斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€?
  ${green}4.${plain} 鍚姩 v2node
  ${green}5.${plain} 鍋滄 v2node
  ${green}6.${plain} 閲嶅惎 v2node
  ${green}7.${plain} 鏌ョ湅 v2node 鐘舵€?
  ${green}8.${plain} 鏌ョ湅 v2node 鏃ュ織
鈥斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€?
  ${green}9.${plain} 璁剧疆 v2node 寮€鏈鸿嚜鍚?
  ${green}10.${plain} 鍙栨秷 v2node 寮€鏈鸿嚜鍚?
鈥斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€斺€?
  ${green}11.${plain} 鏌ョ湅 v2node 鐗堟湰
  ${green}12.${plain} 鍗囩骇 v2node 缁存姢鑴氭湰
  ${green}13.${plain} 鐢熸垚 v2node 閰嶇疆鏂囦欢
  ${green}14.${plain} 鏀捐 VPS 鐨勬墍鏈夌綉缁滅鍙?
  ${green}15.${plain} 閫€鍑鸿剼鏈?
 "
 #鍚庣画鏇存柊鍙姞鍏ヤ笂鏂瑰瓧绗︿覆涓?
    show_status
    echo && read -rp "璇疯緭鍏ラ€夋嫨 [0-15]: " num

    case "${num}" in
        0) config ;;
        1) check_uninstall && install ;;
        2) check_install && update ;;
        3) check_install && uninstall ;;
        4) check_install && start ;;
        5) check_install && stop ;;
        6) check_install && restart ;;
        7) check_install && status ;;
        8) check_install && show_log ;;
        9) check_install && enable ;;
        10) check_install && disable ;;
        11) check_install && show_v2node_version ;;
        12) update_shell ;;
        13) generate_config_file ;;
        14) open_ports ;;
        15) exit ;;
        *) echo -e "${red}璇疯緭鍏ユ纭殑鏁板瓧 [0-15]${plain}" ;;
    esac
}


if [[ $# > 0 ]]; then
    case $1 in
        "start") check_install 0 && start 0 ;;
        "stop") check_install 0 && stop 0 ;;
        "restart") check_install 0 && restart 0 ;;
        "status") check_install 0 && status 0 ;;
        "enable") check_install 0 && enable 0 ;;
        "disable") check_install 0 && disable 0 ;;
        "log") check_install 0 && show_log 0 ;;
        "update") check_install 0 && update 0 $2 ;;
        "config") config $* ;;
        "generate") generate_config_file ;;
        "install") check_uninstall 0 && install 0 ;;
        "uninstall") check_install 0 && uninstall 0 ;;
        "version") check_install 0 && show_v2node_version 0 ;;
        "update_shell") update_shell ;;
        *) show_usage
    esac
else
    show_menu
fi