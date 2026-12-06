# Sourced from env.sh: runtime service defaults, not build paths.
#
# Schema discovery uses $HOME/var/schemas and /var/schemas by default (or
# MESH_SCHEMA_DIR). Service names such as `lmesh` resolve through mesh-init
# definitions. This is runtime discovery, not a build input; deployments can
# supply another catalog.

export MESH_SERVICE_DIR="${MESH_SERVICE_DIR:-/home/system/etc/mesh-init}"
export LMESH_CONTROL_SOCKET="${LMESH_CONTROL_SOCKET:-/run/mesh/lmesh/mesh.sock.cbor}"
export DMESH_LMESH_CONTROL_ENDPOINT="${DMESH_LMESH_CONTROL_ENDPOINT:-unix://${LMESH_CONTROL_SOCKET}}"
# NAN gateway routing is experimental/WIP and disabled by default.
# The role-to-device map is retained only for isolated gateway experiments.
export LMESH_ESP_GATEWAY="${LMESH_ESP_GATEWAY:-}"
export LMESH_ESP_TARGETS="${LMESH_ESP_TARGETS:-lora2=1d4c5e1d,lora3=8e0742c5,lora4=f6fc543d,e5=fcf5c40ef1e8}"

# Defaults for the Wi-Fi flash control plane.  Scripts can be read and run
# without repeating the AP/server details; override these for another lab.
export DMESH_FLASH_SERVER="${DMESH_FLASH_SERVER:-10.78.0.1}"
export DMESH_FLASH_PORT="${DMESH_FLASH_PORT:-3336}"
export DMESH_FLASH_DEVICE_IP="${DMESH_FLASH_DEVICE_IP:-10.78.84.60}"
export DMESH_FLASH_LOG="${DMESH_FLASH_LOG:-$DMESH_REPO/target/recovery-server/all-${DMESH_FLASH_PORT}.log}"
export DMESH_TIMING_DIR="${DMESH_TIMING_DIR:-$DMESH_REPO/target/evidence}"