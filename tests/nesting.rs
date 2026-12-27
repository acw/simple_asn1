use simple_asn1::{der_decode, from_der, ASN1Block, ASN1Class, ASN1DecodeErr, BigUint, FromASN1};

const LIMIT: usize = 64;
const NULL: &[u8] = &[0x05, 0x00];
const CONSTRUCTED_TAGS: &[u8] = &[0x30, 0x31, 0x60, 0xa0, 0xe0];
const NON_UNIVERSAL_TAGS: &[(u8, ASN1Class)] = &[
    (0x60, ASN1Class::Application),
    (0xa0, ASN1Class::ContextSpecific),
    (0xe0, ASN1Class::Private),
];

fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    if body.len() < 128 {
        encoded.push(body.len() as u8);
    } else {
        let bytes = body.len().to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap();
        encoded.push(0x80 | (bytes.len() - first) as u8);
        encoded.extend_from_slice(&bytes[first..]);
    }
    encoded.extend_from_slice(body);
    encoded
}

fn nested(tags: &[u8], leaf: &[u8]) -> Vec<u8> {
    tags.iter()
        .rev()
        .fold(leaf.to_vec(), |body, tag| wrap(*tag, &body))
}

fn assert_nested_null(tags: &[u8]) {
    let blocks = from_der(&nested(tags, NULL)).unwrap();
    assert_eq!(blocks.len(), 1);
    let mut block = &blocks[0];
    for tag in tags {
        block = match (tag, block) {
            (0x30, ASN1Block::Sequence(_, items)) | (0x31, ASN1Block::Set(_, items)) => {
                assert_eq!(items.len(), 1);
                &items[0]
            }
            (0x60 | 0xa0 | 0xe0, ASN1Block::Explicit(class, _, number, item)) => {
                let expected_class = NON_UNIVERSAL_TAGS
                    .iter()
                    .find(|(expected_tag, _)| expected_tag == tag)
                    .unwrap()
                    .1;
                assert_eq!(*class, expected_class);
                assert_eq!(*number, BigUint::from(0u8));
                item
            }
            _ => panic!("unexpected decoded block for tag {:#x}: {:?}", tag, block),
        };
    }
    assert!(matches!(block, ASN1Block::Null(_)));
}

fn assert_limit(tag: u8) {
    assert_nested_null(&[tag; LIMIT - 1]);
    assert_nested_null(&[tag; LIMIT]);
    assert_eq!(
        from_der(&nested(&[tag; LIMIT + 1], NULL)),
        Err(ASN1DecodeErr::NestingTooDeep)
    );
}

#[test]
fn sequence_nesting_limit() {
    assert_limit(0x30);
}

#[test]
fn set_nesting_limit() {
    assert_limit(0x31);
}

#[test]
fn non_universal_constructed_nesting_limit() {
    for (tag, _) in NON_UNIVERSAL_TAGS {
        assert_limit(*tag);
    }
}

#[test]
fn mixed_nesting_shares_one_limit() {
    let mut tags: Vec<u8> = CONSTRUCTED_TAGS
        .iter()
        .copied()
        .cycle()
        .take(LIMIT)
        .collect();
    assert_nested_null(&tags);
    tags.push(0x30);
    assert_eq!(
        from_der(&nested(&tags, NULL)),
        Err(ASN1DecodeErr::NestingTooDeep)
    );
}

#[test]
fn explicit_tag_fallback_does_not_swallow_depth_errors() {
    let too_deep_body = nested(&[0x30; LIMIT], NULL);
    let mut multiple_items = NULL.to_vec();
    multiple_items.extend_from_slice(&too_deep_body);
    for (tag, _) in NON_UNIVERSAL_TAGS {
        for body in [&too_deep_body, &multiple_items] {
            assert_eq!(
                from_der(&wrap(*tag, body)),
                Err(ASN1DecodeErr::NestingTooDeep)
            );
        }
    }
}

#[test]
fn malformed_and_implicit_constructed_content_still_falls_back() {
    let bodies: &[&[u8]] = &[
        &[],
        &[0x05],
        &[0x01, 0x00],
        &[0x04, 0x02, 0x00],
        &[0x05, 0x00, 0x05, 0x00],
    ];
    for (tag, class) in NON_UNIVERSAL_TAGS {
        for body in bodies {
            assert_eq!(
                from_der(&wrap(*tag, body)),
                Ok(vec![ASN1Block::Unknown(
                    *class,
                    true,
                    0,
                    BigUint::from(0u8),
                    body.to_vec(),
                )])
            );
        }
    }
}

#[test]
fn malformed_fallback_at_the_limit_is_preserved() {
    for (tag, class) in NON_UNIVERSAL_TAGS {
        let malformed = wrap(*tag, &[0x05]);
        let blocks = from_der(&nested(&[0x30; LIMIT - 1], &malformed)).unwrap();
        let mut block = &blocks[0];
        for _ in 0..LIMIT - 1 {
            match block {
                ASN1Block::Sequence(_, items) => block = &items[0],
                _ => panic!("expected a SEQUENCE"),
            }
        }
        match block {
            ASN1Block::Unknown(actual_class, true, _, number, body) => {
                assert_eq!(actual_class, class);
                assert_eq!(*number, BigUint::from(0u8));
                assert_eq!(body, &[0x05]);
            }
            _ => panic!("expected malformed content to remain Unknown"),
        }
    }
}

#[test]
fn deeply_nested_input_returns_a_checked_error() {
    let tags: Vec<u8> = CONSTRUCTED_TAGS
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
    assert_eq!(
        from_der(&nested(&tags, NULL)),
        Err(ASN1DecodeErr::NestingTooDeep)
    );
}

#[test]
fn shallow_and_wide_data_is_accepted() {
    for tag in CONSTRUCTED_TAGS {
        assert_nested_null(&[*tag]);
    }

    let input = wrap(0x30, &NULL.repeat(4096));
    let blocks = from_der(&input).unwrap();
    match &blocks[..] {
        [ASN1Block::Sequence(_, items)] => {
            assert_eq!(items.len(), 4096);
            assert!(items.iter().all(|item| matches!(item, ASN1Block::Null(_))));
        }
        _ => panic!("expected one wide SEQUENCE"),
    }

    let input = NULL.repeat(4096);
    assert_eq!(from_der(&input).unwrap().len(), 4096);
}

struct IgnoreBlocks;

impl FromASN1 for IgnoreBlocks {
    type Error = ASN1DecodeErr;

    fn from_asn1(blocks: &[ASN1Block]) -> Result<(Self, &[ASN1Block]), Self::Error> {
        Ok((Self, blocks))
    }
}

#[test]
fn der_decode_enforces_the_same_limit() {
    assert!(der_decode::<IgnoreBlocks>(&nested(&[0x30; LIMIT], NULL)).is_ok());
    assert!(matches!(
        der_decode::<IgnoreBlocks>(&nested(&[0x30; LIMIT + 1], NULL)),
        Err(ASN1DecodeErr::NestingTooDeep)
    ));
}
