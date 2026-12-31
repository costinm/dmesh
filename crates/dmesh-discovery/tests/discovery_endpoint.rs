use dmesh_discovery::{announce::Announce, discovery::multicast_service_endpoint};
#[test]
fn observed_interface_address_and_scope_win_over_cached_other_interface() {
    let mut announce = Announce::discovery([1;16], 8, 0);
    announce.set_udp_link_local_v6("fe80::22".parse::<std::net::Ipv6Addr>().unwrap().octets());
    announce.set_udp_port(3400);
    let actual: std::net::SocketAddr = "[fe80::11%7]:5227".parse().unwrap();
    assert_eq!(multicast_service_endpoint(actual, &announce), "[fe80::11%7]:3400".parse().unwrap());
}
#[test]
fn legacy_esp_uses_service_port_and_other_missing_ports_preserve_sender() {
    let source: std::net::SocketAddr = "[fe80::11%3]:5227".parse().unwrap();
    let mut announce = Announce::discovery([1;16],8,0);
    assert_eq!(multicast_service_endpoint(source,&announce),source);
    announce.device_class=dmesh_discovery::announce::DEVICE_CLASS_ESP32C6;
    assert_eq!(multicast_service_endpoint(source,&announce).port(),3339);
    announce.set_udp_port(3456);
    let source="192.0.2.1:5227".parse().unwrap();
    assert_eq!(multicast_service_endpoint(source,&announce),"192.0.2.1:3456".parse().unwrap());
}
