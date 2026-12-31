//! Radio parsing must remain usable when the firmware rejects heap growth.
use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell};
use dmesh_rawnan::*;

struct CountAlloc;
thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}
unsafe impl GlobalAlloc for CountAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNT.with(|c| { if let Some(n) = c.get() { c.set(Some(n + 1)); } });
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) { unsafe { System.dealloc(p, layout) } }
}
#[global_allocator]
static ALLOC: CountAlloc = CountAlloc;

#[test]
fn receive_descriptor_scan_and_classification_allocate_nothing() {
    let mut frame = build_nan_publish_sdf(
        NAN_DISCOVERY_MAC, [1,2,3,4,5,6], NAN_CLUSTER_BSSID_DEFAULT,
        DMESH_SERVICE_ID, 1, b"primary",
    );
    // More descriptors than the old Vec's initial capacity. Include unrelated
    // and invalid attributes; every complete valid descriptor still matters.
    for instance in 2..8 {
        frame.extend_from_slice(&[0x03, 10, 0]);
        frame.extend_from_slice(&DMESH_SERVICE_ID);
        frame.extend_from_slice(&[instance, 0, 2, 0]);
    }
    frame.extend_from_slice(&[0x03, 1, 0, 0]); // invalid SDA, safely skipped
    frame.extend_from_slice(&[0xff, 0, 0]); // unrelated empty attribute
    frame.extend_from_slice(&[0x03, 255, 255, 0]); // truncated trailing attribute
    let followup = build_nan_followup_sdf(
        NAN_DISCOVERY_MAC, [1,2,3,4,5,6], NAN_CLUSTER_BSSID_DEFAULT,
        DMESH_SERVICE_ID, 1, b"reply",
    );
    // Confirm this allocator observes the allocating compatibility API too.
    COUNT.with(|c| c.set(Some(0)));
    let owned = service_descriptors(&frame);
    let owned_allocations = COUNT.with(|c| c.replace(None)).unwrap();
    assert!(owned_allocations > 0);
    assert_eq!(owned.len(), 7);
    COUNT.with(|c| c.set(Some(0)));
    let mut count = 0;
    let mut last = 0;
    for item in service_descriptors_iter(&frame) {
        count += 1;
        last = item.descriptor.instance;
    }
    let primary = service_descriptor(&frame, DMESH_SERVICE_ID).unwrap();
    let kind = classify(&frame);
    let _ = active_subscribe_service_info(&frame, DMESH_SERVICE_ID);
    let followup_kind = classify(&followup);
    let reply = followup_service_info(&followup, DMESH_SERVICE_ID);
    // Exercise every truncated prefix, including invalid outer NAN headers.
    for end in 0..frame.len() {
        let _ = service_descriptors_iter(&frame[..end]).count();
        let _ = classify(&frame[..end]);
    }
    let allocations = COUNT.with(|c| c.replace(None)).unwrap();
    assert_eq!(allocations, 0);
    assert_eq!(count, 7);
    assert_eq!(last, 7);
    assert_eq!(primary.payload, b"primary");
    assert_eq!(kind, FrameKind::Sdf);
    assert_eq!(followup_kind, FrameKind::Followup);
    assert_eq!(reply, Some(&b"reply"[..]));
}
