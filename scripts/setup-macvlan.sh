#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ENV_FILE:-${SCRIPT_DIR}/../.env}"

# Prefer a value already present in the environment, then the project's .env.
env_or_file() {
  local key="$1" fallback="$2" value=""
  value="$(printenv "${key}" 2>/dev/null || true)"
  if [[ -z "${value}" && -f "${ENV_FILE}" ]]; then
    value="$(sed -n -E "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*//p" "${ENV_FILE}" | tail -n 1 | tr -d '\r')"
    value="${value%%#*}"
  fi
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  if [[ "${value}" == \"*\" && "${value}" == *\" ]]; then
    value="${value:1:${#value}-2}"
  elif [[ "${value}" == \'*\' && "${value}" == *\' ]]; then
    value="${value:1:${#value}-2}"
  fi
  printf '%s' "${value:-${fallback}}"
}

PARENT_IFACE="$(env_or_file MACVLAN_PARENT eno1)"
NETWORK_NAME="$(env_or_file MACVLAN_NETWORK lan)"
SUBNET="$(env_or_file LAN_SUBNET 192.168.0.0/24)"
GATEWAY="$(env_or_file LAN_GATEWAY 192.168.0.1)"
CONTAINER_IP="$(env_or_file CONTAINER_IP 192.168.0.200)"
SHIM_IFACE="$(env_or_file MACVLAN_SHIM_IFACE mac0)"
SHIM_IP="$(env_or_file MACVLAN_SHIM_IP 192.168.0.201)"
ENABLE_HOST_SHIM="$(env_or_file ENABLE_HOST_SHIM 0)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo $0" >&2
  exit 1
fi

for cmd in docker ip; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "Required command not found: ${cmd}" >&2
    exit 1
  fi
done

if ! ip link show "${PARENT_IFACE}" >/dev/null 2>&1; then
  echo "Parent interface not found: ${PARENT_IFACE}" >&2
  exit 1
fi

# Respect DATAPLANE from the shell or the project's .env file.
DATA_PLANE="$(env_or_file DATAPLANE auto)"

if [[ "${DATA_PLANE}" == "auto" ]]; then
  kernel_release="$(uname -r)"
  kernel_major="${kernel_release%%.*}"
  kernel_rest="${kernel_release#*.}"
  kernel_minor="${kernel_rest%%.*}"
  if [[ "${kernel_major}" =~ ^[0-9]+$ && "${kernel_minor}" =~ ^[0-9]+$ ]] && (( kernel_major < 3 || (kernel_major == 3 && kernel_minor < 18) )); then
    # nf_tables NAT requires kernel >= 3.18; CentOS 7 uses 3.10.
    DATA_PLANE="iptables"
  else
    DATA_PLANE="nftables"
  fi
fi

case "${DATA_PLANE}" in
  nftables|iptables)
    ;;
  *)
    echo "Invalid DATAPLANE '${DATA_PLANE}'. Use auto, nftables, or iptables." >&2
    exit 1
    ;;
esac

if ! command -v modprobe >/dev/null 2>&1; then
  echo "Warning: modprobe not found; ensure the host kernel provides ${DATA_PLANE} NAT support." >&2
elif [[ "${DATA_PLANE}" == "nftables" ]]; then
  failed_modules=()
  for module in nf_tables nf_nat nft_chain_nat nft_nat nf_conntrack; do
    if ! modprobe "${module}" >/dev/null 2>&1; then
      failed_modules+=("${module}")
    fi
  done
  if ((${#failed_modules[@]} > 0)); then
    echo "Warning: could not load some nftables NAT modules: ${failed_modules[*]}" >&2
    echo "If the container reports 'chain prerouting_nat ... No such file or directory'," >&2
    echo "install the host kernel's nftables modules or use DATAPLANE=iptables on CentOS 7." >&2
  else
    echo "Host nftables NAT modules are loaded."
  fi
else
  failed_core=()
  for module in ip_tables iptable_filter iptable_nat iptable_raw nf_conntrack nf_conntrack_ipv4 nf_nat nf_nat_ipv4 xt_REDIRECT ip6_tables ip6table_filter ip6table_raw nf_conntrack_ipv6 nf_nat_ipv6; do
    if ! modprobe "${module}" >/dev/null 2>&1; then
      case "${module}" in
        ip_tables|iptable_filter|iptable_nat|iptable_raw|nf_conntrack|nf_nat|xt_REDIRECT)
          failed_core+=("${module}")
          ;;
      esac
    fi
  done
  if ((${#failed_core[@]} > 0)); then
    echo "Warning: could not load iptables core modules: ${failed_core[*]}" >&2
    echo "On CentOS 7 check: sudo modprobe ip_tables iptable_filter iptable_nat iptable_raw nf_conntrack nf_nat xt_REDIRECT" >&2
  else
    echo "Host iptables legacy modules are loaded."
  fi
fi

echo "Dataplane: ${DATA_PLANE} (kernel $(uname -r))"

ip link set "${PARENT_IFACE}" promisc on

if docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then
  existing_parent="$(docker network inspect -f '{{index .Options "parent"}}' "${NETWORK_NAME}")"
  existing_subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "${NETWORK_NAME}")"
  existing_gateway="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "${NETWORK_NAME}")"
  if [[ "${existing_parent}" != "${PARENT_IFACE}" || "${existing_subnet}" != "${SUBNET}" || "${existing_gateway}" != "${GATEWAY}" ]]; then
    echo "Docker network '${NETWORK_NAME}' already exists with different settings:" >&2
    echo "  parent=${existing_parent} subnet=${existing_subnet} gateway=${existing_gateway}" >&2
    echo "Expected:" >&2
    echo "  parent=${PARENT_IFACE} subnet=${SUBNET} gateway=${GATEWAY}" >&2
    echo "Remove or rename the old network before retrying." >&2
    exit 1
  fi
  echo "Docker macvlan network '${NETWORK_NAME}' already exists and matches."
else
  docker network create \
    --driver macvlan \
    --subnet "${SUBNET}" \
    --gateway "${GATEWAY}" \
    --aux-address "host-shim=${SHIM_IP}" \
    --opt "parent=${PARENT_IFACE}" \
    "${NETWORK_NAME}" >/dev/null
  echo "Created Docker macvlan network '${NETWORK_NAME}' on ${PARENT_IFACE}."
fi

if [[ "${ENABLE_HOST_SHIM}" == "1" ]]; then
  if ! ip link show "${SHIM_IFACE}" >/dev/null 2>&1; then
    ip link add "${SHIM_IFACE}" link "${PARENT_IFACE}" type macvlan mode bridge
    ip addr add "${SHIM_IP}/32" dev "${SHIM_IFACE}"
    ip link set "${SHIM_IFACE}" up
  else
    ip link set "${SHIM_IFACE}" up
    if ! ip -4 addr show dev "${SHIM_IFACE}" | grep -Fq "inet ${SHIM_IP}/32"; then
      ip addr add "${SHIM_IP}/32" dev "${SHIM_IFACE}"
    fi
  fi
  ip route replace "${CONTAINER_IP}/32" dev "${SHIM_IFACE}"
  echo "Host access shim enabled: ${SHIM_IFACE} (${SHIM_IP}) -> ${CONTAINER_IP}."
  echo "Make sure ${SHIM_IP} is not assigned to another LAN device."
else
  echo "Host shim not enabled. Other LAN devices can reach ${CONTAINER_IP}; to reach it from this Docker host, rerun with ENABLE_HOST_SHIM=1."
fi

echo "Parent NIC: ${PARENT_IFACE} | Docker network: ${NETWORK_NAME} | Subnet: ${SUBNET} | Gateway: ${GATEWAY}"
