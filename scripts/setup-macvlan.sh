#!/usr/bin/env bash
set -euo pipefail

PARENT_IFACE="${MACVLAN_PARENT:-eno1}"
NETWORK_NAME="${MACVLAN_NETWORK:-lan}"
SUBNET="${LAN_SUBNET:-192.168.0.0/24}"
GATEWAY="${LAN_GATEWAY:-192.168.0.1}"
CONTAINER_IP="${CONTAINER_IP:-192.168.0.200}"
SHIM_IFACE="${MACVLAN_SHIM_IFACE:-mac0}"
SHIM_IP="${MACVLAN_SHIM_IP:-192.168.0.201}"
ENABLE_HOST_SHIM="${ENABLE_HOST_SHIM:-0}"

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

# nftables NAT chains are kernel modules on many hosts. Containers normally
# lack CAP_SYS_MODULE, so load them from the host before starting the gateway.
if command -v modprobe >/dev/null 2>&1; then
  missing_modules=0
  for module in nf_tables nf_nat nft_chain_nat nft_nat nf_conntrack; do
    if ! modprobe "${module}" >/dev/null 2>&1; then
      missing_modules=1
    fi
  done
  if [[ "${missing_modules}" -ne 0 ]]; then
    echo "Warning: could not load all nftables NAT modules." >&2
    echo "If the container reports 'chain prerouting_nat ... No such file or directory'," >&2
    echo "install the host kernel's nftables modules (for example linux-modules-extra-$(uname -r))" >&2
    echo "and rerun this script." >&2
  else
    echo "Host nftables NAT modules are loaded."
  fi
else
  echo "Warning: modprobe not found; ensure the host kernel provides nftables NAT support." >&2
fi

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
