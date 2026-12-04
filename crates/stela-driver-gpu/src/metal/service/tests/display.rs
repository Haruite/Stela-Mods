use super::{MockBackend, MockCompiler, device_on, service};
use crate::metal::{
    binding::ComposeFormat,
    device::display::{DisplayFrame, DisplayLayer, DisplayPlane},
    error::Error,
    service::{ServiceHost, SharedService},
};
use alloc::{boxed::Box, vec};
use stela_contracts::gate::MemoryRange;

type Shared = SharedService<MockBackend, MockCompiler>;

const HOST: ServiceHost = ServiceHost {
    relax: || panic!("nothing waits past its bound"),
    relax_within: || false,
    stack: 0x4000,
    run: |_, call| call(),
    report: |_| {},
    note: |_| {},
    ticks: || 0,
    served: |_| {},
    wake: || {},
    bundle: |_| panic!("no kext reports"),
    job_waiting: || {},
};

fn frame() -> DisplayFrame {
    DisplayFrame {
        pitch: 64,
        width: 16,
        rows: 0..2,
        layers: vec![DisplayLayer {
            color: DisplayPlane {
                ranges: vec![MemoryRange {
                    address: 0x8000_0000,
                    bytes: 0x1000,
                }],
                origin: 0,
            },
            alpha: None,
            stride: 64,
            alpha_stride: 0,
            format: ComposeFormat::Bgra8,
            premultiplied: false,
            source: [0, 0, 16, 2],
            surface: 0,
            destination: [0, 0, 16, 2],
        }],
    }
}

#[test]
fn a_display_composition_completes_as_the_gpu_finishes_it() {
    let shared = Shared::new(service(), HOST);
    let mut buffers = [(Some(3), 128), (Some(4), 128)];
    let target = shared.share_scanouts(&mut buffers).unwrap().unwrap();
    assert_eq!(buffers, [(None, 128), (None, 128)]);
    assert_eq!(target.len(), 2);
    let (serial, copied) = shared.compose_display(&target, 1, &frame()).unwrap();
    assert_eq!(copied, 0);
    assert_eq!(shared.display_composed(&target, serial), Some(false));
    {
        let mut turn = shared.try_turn().unwrap();
        turn.device().backend().finish();
    }
    // The GPU's interrupt, which the platform's waiter takes.
    shared.interrupted();
    assert_eq!(shared.display_composed(&target, serial), Some(true));
    assert!(matches!(
        shared.compose_display(&target, 2, &frame()),
        Err(Error::Invalid(_))
    ));
    shared.release_display(target);
}

#[test]
fn a_busy_service_refuses_a_composition_past_the_wait_bound() {
    let shared = Shared::new(service(), HOST);
    let target = shared
        .share_scanouts(&mut [(Some(3), 128)])
        .unwrap()
        .unwrap();
    shared.set_wait_bound(1);
    let held = shared.try_turn().unwrap();
    assert!(matches!(
        shared.compose_display(&target, 0, &frame()),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(
        shared.display_composed(&target, 1),
        Some(false),
        "a held service is not waited for"
    );
    let mut buffers = [(Some(4), 128)];
    assert!(shared.share_scanouts(&mut buffers).is_none());
    drop(held);
    assert_eq!(buffers, [(Some(4), 128)]);
}

#[test]
fn a_reopened_device_imports_scanout_buffers_again() {
    let service = service().with_reopen(Box::new(|| Ok(device_on(MockBackend::new()))));
    let shared = Shared::new(service, HOST);
    let mut buffers = [(Some(3), 128)];
    let first = shared.share_scanouts(&mut buffers).unwrap().unwrap();
    let generation = shared.display_generation();

    shared.try_turn().unwrap().device().mark_lost();
    buffers[0].0 = Some(4);
    assert!(matches!(
        shared.share_scanouts(&mut buffers),
        Some(Err(Error::DeviceLost))
    ));
    assert_eq!(buffers, [(Some(4), 128)]);

    shared.try_turn().unwrap().connect().unwrap();
    assert_ne!(shared.display_generation(), generation);
    assert!(matches!(
        shared.compose_display(&first, 0, &frame()),
        Err(Error::DeviceLost)
    ));
    let reopened = shared.share_scanouts(&mut buffers).unwrap().unwrap();
    assert_eq!(buffers, [(None, 128)]);
    assert!(shared.compose_display(&reopened, 0, &frame()).is_ok());
}
