use std::net::TcpListener;
use std::thread;

use s7::Error;
use s7::partner::{Partner, PartnerOptions, Received};

fn pair(passive_pdu: u16) -> (Partner, Partner) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let options = PartnerOptions {
            pdu_length: passive_pdu,
            ..PartnerOptions::default()
        };
        Partner::accept(&listener, options).unwrap()
    });
    let options = PartnerOptions {
        port,
        r_id: 0x0102_0304,
        ..PartnerOptions::default()
    };
    let active = Partner::connect("127.0.0.1", options).unwrap();
    (active, server.join().unwrap())
}

#[test]
fn bsend_and_usend_between_partners() {
    let (mut active, mut passive) = pair(240);
    assert_eq!((active.pdu_length(), passive.pdu_length()), (240, 240));

    let small = b"hello".to_vec();
    let big: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    let sender = thread::spawn(move || {
        active.b_send(&small).unwrap();
        active.b_send(&big).unwrap();
        active.u_send(&[b"abc", b"de", b"f"]).unwrap();
        active
    });
    assert_eq!(
        passive.b_recv().unwrap(),
        Received::Block {
            r_id: 0x0102_0304,
            data: b"hello".to_vec()
        }
    );
    let Received::Block { data, .. } = passive.b_recv().unwrap() else {
        panic!("expected a block");
    };
    assert_eq!(
        data,
        (0..1000u32).map(|i| (i * 7) as u8).collect::<Vec<_>>()
    );
    assert_eq!(
        passive.b_recv().unwrap(),
        Received::Usend {
            r_id: 0x0102_0304,
            items: vec![b"abc".to_vec(), b"de".to_vec(), b"f".to_vec()]
        }
    );
    let mut active = sender.join().unwrap();
    assert_eq!(active.stats().bytes_sent, 1011);
    assert_eq!(passive.stats().bytes_recv, 1011);

    passive.set_r_id(9);
    let receiver = thread::spawn(move || active.b_recv().unwrap());
    passive.b_send(b"back").unwrap();
    assert_eq!(
        receiver.join().unwrap(),
        Received::Block {
            r_id: 9,
            data: b"back".to_vec()
        }
    );
}

#[test]
fn refuses_oversized_sends() {
    let (mut active, _passive) = pair(480);
    assert!(matches!(
        active.b_send(&vec![0; 65535]),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(active.u_send(&[]), Err(Error::InvalidArgument(_))));
    assert!(matches!(
        active.u_send(&[&[0; 460]]),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(active.stats().send_errors, 3);
}
