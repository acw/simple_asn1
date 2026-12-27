use simple_asn1::{from_der, ASN1Block, ASN1DecodeErr, BigUint, OID};

fn der_length(length: usize) -> Vec<u8> {
    if length < 128 {
        return vec![length as u8];
    }
    let bytes = length.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap();
    let mut encoded = vec![0x80 | (bytes.len() - first) as u8];
    encoded.extend_from_slice(&bytes[first..]);
    encoded
}

#[test]
fn high_tags_preserve_base_128_values() {
    for (digits, value) in [
        (vec![0], 0u32),
        (vec![0x7f], 127),
        (vec![0x81, 0], 128),
        (vec![0x81, 1], 129),
        (vec![0xff, 0x7f], 16383),
        (vec![0x80, 0x81, 0], 128),
        (vec![0x80, 0x80, 0], 0),
        (vec![0x80, 0x7f], 127),
    ] {
        let mut encoded = vec![0x9f];
        encoded.extend(digits);
        encoded.push(0);
        let decoded = from_der(&encoded).unwrap();
        match decoded.as_slice() {
            [ASN1Block::Unknown(_, false, 0, tag, body)] => {
                assert_eq!(*tag, BigUint::from(value));
                assert!(body.is_empty());
            }
            other => panic!("unexpected decoded tag: {:?}", other),
        }
    }
}

#[test]
fn long_tag_preserves_every_digit() {
    let digit_count = 256 * 1024;
    let mut encoded = vec![0x9f];
    encoded.resize(digit_count, 0xff);
    encoded.extend_from_slice(&[0x7f, 0]);
    let decoded = from_der(&encoded).unwrap();
    match decoded.as_slice() {
        [ASN1Block::Unknown(_, false, 0, tag, body)] => {
            let expected = (BigUint::from(1u8) << (digit_count * 7)) - BigUint::from(1u8);
            assert_eq!(*tag, expected);
            assert!(body.is_empty());
        }
        other => panic!("unexpected decoded tag: {:?}", other),
    }
}

#[test]
fn long_oid_arc_preserves_every_digit() {
    let digit_count = 256 * 1024;
    let mut body = vec![0x2a]; // OID 1.2 followed by a large third component.
    body.resize(digit_count, 0xff);
    body.push(0x7f);
    let mut encoded = vec![0x06];
    encoded.extend(der_length(body.len()));
    encoded.extend(body);
    let decoded = from_der(&encoded).unwrap();
    match decoded.as_slice() {
        [ASN1Block::ObjectIdentifier(0, oid)] => {
            let expected = (BigUint::from(1u8) << (digit_count * 7)) - BigUint::from(1u8);
            assert_eq!(
                oid,
                &OID::new(vec![BigUint::from(1u8), BigUint::from(2u8), expected])
            );
        }
        other => panic!("unexpected decoded OID: {:?}", other),
    }
}

#[test]
fn unterminated_tag_and_oid_arc_remain_incomplete() {
    for encoded in [
        vec![0x9f],
        vec![0x9f, 0x81],
        vec![0x9f, 0x80, 0x80],
        vec![0x06, 0x02, 0x2a, 0x81],
        vec![0x06, 0x03, 0x2a, 0x80, 0x80],
    ] {
        assert_eq!(from_der(&encoded), Err(ASN1DecodeErr::Incomplete));
    }
}
