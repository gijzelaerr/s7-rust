use s7::discovery::{self, Device, Frame as DcpFrame, Tlv};
use s7::logo::{VmAddress, VmKind};
use s7::partner::{Ack, BsendUnit, Frame, Outcome, RecvState, UsendFrame, bsend_units};
use s7::ppi::{self, Link, PpiArea, PpiTransport};

#[test]
fn logo_addresses() {
    let a = VmAddress::parse("V10.3").unwrap();
    assert_eq!((a.kind, a.start, a.access()), (VmKind::Bit, 83, (10, 1)));
    assert_eq!(a.to_string(), "V10.3");
    assert_eq!(a.decode(&[0x08]), Some(1));
    assert_eq!(a.encode(0, 0xff), Some(vec![0xf7]));
    let w = VmAddress::parse("VW020").unwrap();
    assert_eq!(
        (w.to_string(), w.decode(&[0xff, 0xfe])),
        ("VW20".to_string(), Some(-2))
    );
    assert_eq!(w.encode(40000, 0), None);
    for bad in ["V10.8", "V12345.0", "W10", "VW", "V1a"] {
        assert!(VmAddress::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn partner_frames_round_trip() {
    let u = BsendUnit {
        pdu_ref: 7,
        sequence: 0,
        du_ref: 1,
        last: true,
        r_id: 0x0102_0304,
        block_length: Some(3),
        payload: vec![9, 8, 7],
    };
    let bytes = u.encode();
    assert_eq!(
        s7::internal::hex::encode(&bytes),
        "320700000007000c0011000112081246010001000000ff09000d12061300010203040003090807"
    );
    assert_eq!(BsendUnit::decode(&bytes).unwrap(), u);
    let ack = Ack {
        pdu_ref: 7,
        sequence: 1,
        error_code: 0,
    };
    assert_eq!(Ack::decode(&ack.encode()).unwrap(), ack);
    let f = UsendFrame {
        pdu_ref: 0,
        r_id: 5,
        items: vec![vec![1], vec![2, 3]],
    };
    assert_eq!(UsendFrame::decode(&f.encode()).unwrap(), f);
}

#[test]
fn bsend_fragments_reassemble() {
    let data: Vec<u8> = (0..500u32).map(|i| i as u8).collect();
    let units = bsend_units(240, 1, 3, 9, 1, &data);
    assert!(units.len() > 1);
    let mut st = RecvState::new(0);
    let outcome = st.run(units.into_iter().map(Frame::Bsend)).unwrap();
    assert_eq!(outcome, Outcome::Block(data));
    assert!(st.acks.iter().all(|&(_, seq)| seq == 1));
}

struct Port {
    input: Vec<u8>,
    pos: usize,
    writes: Vec<Vec<u8>>,
}

impl std::io::Read for Port {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.input.len() - self.pos);
        buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl std::io::Write for Port {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writes.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn ppi_exchange_and_requests() {
    assert_eq!(
        ppi::encode_sd1(2, 0, 0x5c).unwrap(),
        vec![0x10, 2, 0, 0x5c, 0x5e, 0x16]
    );
    let reply = ppi::encode_sd2(0, 2, 0x08, &[0x32, 0x03]).unwrap();
    let mut input = vec![ppi::SC];
    input.extend(&reply);
    let mut port = Port {
        input,
        pos: 0,
        writes: Vec::new(),
    };
    let got = PpiTransport::new(&mut port, Link::default())
        .exchange(&[0x32, 0x01])
        .unwrap();
    assert_eq!(got, vec![0x32, 0x03]);
    assert_eq!(port.writes.len(), 2);
    assert_eq!(port.writes[1], ppi::encode_sd1(2, 0, 0x5c).unwrap());
    let req = ppi::read_request(1, PpiArea::V, 10, 4, 240).unwrap();
    assert_eq!(
        s7::internal::hex::encode(&req),
        "320100000001000e00000401120a10020004000184000050"
    );
    assert!(ppi::read_request(1, PpiArea::V, 0, 300, 240).is_err());
}

#[test]
fn dcp_identify() {
    let mac = [2, 0, 0, 0, 0, 1];
    let req = discovery::identify_request(discovery::IDENTIFY_MULTICAST, mac, 0x1234);
    assert_eq!(
        s7::internal::hex::encode(&req),
        "010ecf0000000200000000018892fefe05000000123400800004ffff0000"
    );
    let response = DcpFrame {
        dst: mac,
        src: [8, 0, 6, 1, 2, 3],
        frame_id: 0xfeff,
        service_id: 5,
        service_type: 1,
        xid: 0x1234,
        delay: 0,
        blocks: vec![
            Tlv {
                opt: 2,
                subopt: 2,
                value: b"\0\0plc1".to_vec(),
            },
            Tlv {
                opt: 1,
                subopt: 2,
                value: vec![0, 0, 192, 168, 0, 1, 255, 255, 255, 0, 0, 0, 0, 0],
            },
        ],
        padding: vec![0; 4],
    }
    .encode();
    let f = discovery::response_for(&mac, 0x1234, &response)
        .unwrap()
        .unwrap();
    let d = Device::of(&f).unwrap();
    assert_eq!(
        (d.name.as_str(), d.ip_text(), d.mac_text()),
        (
            "plc1",
            "192.168.0.1".to_string(),
            "08:00:06:01:02:03".to_string()
        )
    );
    assert_eq!(discovery::response_for(&mac, 1, &response).unwrap(), None);
}
