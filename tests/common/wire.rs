//! The protobuf wire format read without prost, so a test holds encoded
//! messages to the field numbers and wire types the `.proto` files give.

/// A field's value as the wire carries it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

impl<'a> Value<'a> {
    /// The bytes of a length-delimited field: a string, bytes or a message.
    pub fn bytes(self) -> &'a [u8] {
        match self {
            Value::Bytes(bytes) => bytes,
            other => panic!("not length-delimited: {other:?}"),
        }
    }

    pub fn varint(self) -> u64 {
        match self {
            Value::Varint(value) => value,
            other => panic!("not a varint: {other:?}"),
        }
    }
}

/// Every field of the message `bytes` encodes, by number, in wire order.
pub fn fields(mut bytes: &[u8]) -> Vec<(u32, Value<'_>)> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let key = varint(&mut bytes);
        let number = u32::try_from(key >> 3).expect("a field number");
        let value = match key & 7 {
            0 => Value::Varint(varint(&mut bytes)),
            1 => Value::Fixed64(u64::from_le_bytes(take(&mut bytes))),
            2 => {
                let len = usize::try_from(varint(&mut bytes)).unwrap();
                assert!(len <= bytes.len(), "field {number} runs past the end");
                let (value, rest) = bytes.split_at(len);
                bytes = rest;
                Value::Bytes(value)
            },
            5 => Value::Fixed32(u32::from_le_bytes(take(&mut bytes))),
            other => panic!("field {number} has wire type {other}"),
        };
        fields.push((number, value));
    }
    fields
}

/// Every field of the message `bytes` encodes, by number, a repeated
/// field's values in wire order.
pub fn by_number(bytes: &[u8]) -> Vec<(u32, Value<'_>)> {
    let mut fields = fields(bytes);
    fields.sort_by_key(|&(number, _)| number);
    fields
}

/// The numbers of the fields `bytes` encodes, ascending, a repeated field's
/// once per value.
pub fn numbers(bytes: &[u8]) -> Vec<u32> {
    by_number(bytes)
        .into_iter()
        .map(|(number, _)| number)
        .collect()
}

/// The values of field `number`, in wire order.
pub fn field(bytes: &[u8], number: u32) -> Vec<Value<'_>> {
    fields(bytes)
        .into_iter()
        .filter(|&(n, _)| n == number)
        .map(|(_, value)| value)
        .collect()
}

/// The value of field `number`, which `bytes` holds once.
pub fn one(bytes: &[u8], number: u32) -> Value<'_> {
    let values = field(bytes, number);
    assert_eq!(values.len(), 1, "field {number}'s occurrences");
    values[0]
}

fn varint(bytes: &mut &[u8]) -> u64 {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().expect("a varint's byte");
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
    }
    panic!("a varint longer than ten bytes")
}

fn take<const N: usize>(bytes: &mut &[u8]) -> [u8; N] {
    let (value, rest) = bytes.split_first_chunk().expect("a fixed field");
    *bytes = rest;
    *value
}
