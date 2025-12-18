use signature::Signer;
use ssh_agent_client_rs::{Client, Error, Identity};
use ssh_encoding::{Decode, Encode};
use ssh_key::Signature;
use ssh_key::{PrivateKey, PublicKey};

mod mock;
use mock::MockSocket;

const LIST_IDENTITIES: &[u8] = b"\0\0\0\x01\x0b";
const IDENTITIES_RESPONSE: &[u8] = include_bytes!("data/ssh-add_response.bin");
const SUCCESS_RESPONSE: &[u8] = b"\0\0\0\x01\x06";

const TEST_DATA: &[u8] = b"foobar";

#[test]
fn test_list_all_identities() {
    let socket = MockSocket::new(LIST_IDENTITIES, IDENTITIES_RESPONSE);
    let mut client = Client::with_read_write(Box::new(socket));
    let result: Vec<Identity> = client
        .list_all_identities()
        .expect("failed to list identities");

    let identity: Identity = PublicKey::from_openssh(include_str!("data/id_ed25519.pub"))
        .unwrap()
        .into();
    assert_eq!(vec![identity], result);
}

#[test]
fn test_sign_with_identity() {
    let socket = MockSocket::new(
        include_bytes!("data/sign_request.bin"),
        include_bytes!("data/sign_response.bin"),
    );

    let mut public_key: PublicKey =
        PublicKey::from_openssh(include_str!("data/id_ed25519.pub")).unwrap();
    // let's verify that changing the comment doesn't affect the request sent
    public_key.set_comment("another comment");
    let pubkey_identity: Identity = public_key.into();

    let private_key = PrivateKey::from_openssh(include_str!("data/id_ed25519")).unwrap();

    let mut client = Client::with_read_write(Box::new(socket));

    let result = client.sign(pubkey_identity, TEST_DATA).unwrap();

    assert_eq!(private_key.key_data().sign(TEST_DATA.as_ref()), result);
}

#[test]
fn test_sign_remote_failure() {
    let socket = MockSocket::new(
        include_bytes!("data/sign_request.bin"),
        include_bytes!("data/failure_response.bin"),
    );

    let public_key = PublicKey::from_openssh(include_str!("data/id_ed25519.pub")).unwrap();

    let mut client = Client::with_read_write(Box::new(socket));
    let result = client.sign(&public_key, TEST_DATA).unwrap_err();
    assert!(matches!(result, Error::RemoteFailure));
}

#[test]
fn test_sign_invalid_response() {
    let socket = MockSocket::new(
        include_bytes!("data/sign_request.bin"),
        include_bytes!("data/sign_request.bin"),
    );

    let key = PublicKey::from_openssh(include_str!("data/id_ed25519.pub")).unwrap();

    let mut client = Client::with_read_write(Box::new(socket));
    let result = client.sign(&key, TEST_DATA).unwrap_err();
    match result {
        Error::UnknownMessageType(_) => {}
        result => panic!("{}", result),
    }
}

#[test]
fn test_sk_ecdsa_sha2_signature() {
    let bytes = include_bytes!("data/sk_ecdsa_signature.bin");
    Signature::decode(&mut bytes.as_ref()).unwrap();
}

#[test]
fn test_add_identity_with_timeout() {
    use ssh_key::PrivateKey;
    use std::time::Duration;

    let private_key = PrivateKey::from_openssh(include_str!("data/id_ed25519")).unwrap();
    let timeout_duration = Duration::from_secs(3600); // 1 hour

    // Manually construct the expected message for SSH_AGENTC_ADD_ID_CONSTRAINED
    // Format:
    // byte      SSH_AGENTC_ADD_ID_CONSTRAINED (25)
    // string    key blob
    // string    key comment
    // uint32    number of constraints (hardcoded to 1 for this test)
    // byte      SSH_AGENT_CONSTRAIN_LIFETIME (1)
    // uint32    lifetime (seconds)

    let mut expected_message_payload = Vec::new();
    expected_message_payload.push(25); // SSH_AGENTC_ADD_ID_CONSTRAINED

    // Key blob
    private_key
        .key_data()
        .encode(&mut expected_message_payload)
        .unwrap();

    // Key comment
    let comment = private_key.comment();
    let comment_len = comment.len() as u32;
    expected_message_payload.extend_from_slice(&comment_len.to_be_bytes());
    expected_message_payload.extend_from_slice(comment.as_bytes());

    // Constraints data
    // For now, we are embedding the constraint directly as a byte array from the lib.rs encode method
    // Lifetime constraint: type (1 byte) + duration (4 bytes)
    expected_message_payload.push(1); // SSH_AGENT_CONSTRAIN_LIFETIME
    let seconds = timeout_duration.as_secs() as u32;
    expected_message_payload.extend_from_slice(&seconds.to_be_bytes());

    let message_len = expected_message_payload.len() as u32;
    let mut expected_bytes_vec = Vec::new();
    expected_bytes_vec.extend_from_slice(&message_len.to_be_bytes());
    expected_bytes_vec.extend_from_slice(&expected_message_payload);

    let expected_bytes: &'static [u8] = Box::leak(expected_bytes_vec.into_boxed_slice());

    let socket = MockSocket::new(expected_bytes, SUCCESS_RESPONSE);
    let mut client = Client::with_read_write(Box::new(socket));

    client
        .add_identity_with_timeout(&private_key, timeout_duration)
        .expect("failed to add identity with timeout");
}

#[test]
fn test_add_identity_with_confirm_constraint() {
    use ssh_agent_client_rs::AddIdentityConstraint;
    use ssh_key::PrivateKey;

    let private_key = PrivateKey::from_openssh(include_str!("data/id_ed25519")).unwrap();

    let mut expected_message_payload = Vec::new();
    expected_message_payload.push(25); // SSH_AGENTC_ADD_ID_CONSTRAINED

    // Key blob
    private_key
        .key_data()
        .encode(&mut expected_message_payload)
        .unwrap();

    // Key comment
    let comment = private_key.comment();
    let comment_len = comment.len() as u32;
    expected_message_payload.extend_from_slice(&comment_len.to_be_bytes());
    expected_message_payload.extend_from_slice(comment.as_bytes());

    // Constraints data
    expected_message_payload.push(2); // SSH_AGENT_CONSTRAIN_CONFIRM

    let message_len = expected_message_payload.len() as u32;
    let mut expected_bytes_vec = Vec::new();
    expected_bytes_vec.extend_from_slice(&message_len.to_be_bytes());
    expected_bytes_vec.extend_from_slice(&expected_message_payload);

    let expected_bytes: &'static [u8] = Box::leak(expected_bytes_vec.into_boxed_slice());

    let socket = MockSocket::new(expected_bytes, SUCCESS_RESPONSE);
    let mut client = Client::with_read_write(Box::new(socket));

    client
        .add_identity_with_constraints(&private_key, &[AddIdentityConstraint::Confirm])
        .expect("failed to add identity with confirm constraint");
}

#[test]
fn test_add_identity_with_multiple_constraints() {
    use ssh_agent_client_rs::AddIdentityConstraint;
    use ssh_key::PrivateKey;
    use std::time::Duration;

    let private_key = PrivateKey::from_openssh(include_str!("data/id_ed25519")).unwrap();
    let timeout_duration = Duration::from_secs(1800); // 30 minutes

    let mut expected_message_payload = Vec::new();
    expected_message_payload.push(25); // SSH_AGENTC_ADD_ID_CONSTRAINED

    // Key blob
    private_key
        .key_data()
        .encode(&mut expected_message_payload)
        .unwrap();

    // Key comment
    let comment = private_key.comment();
    let comment_len = comment.len() as u32;
    expected_message_payload.extend_from_slice(&comment_len.to_be_bytes());
    expected_message_payload.extend_from_slice(comment.as_bytes());

    // Constraints data (Lifetime then Confirm)
    expected_message_payload.push(1); // SSH_AGENT_CONSTRAIN_LIFETIME
    let seconds = timeout_duration.as_secs() as u32;
    expected_message_payload.extend_from_slice(&seconds.to_be_bytes());

    expected_message_payload.push(2); // SSH_AGENT_CONSTRAIN_CONFIRM

    let message_len = expected_message_payload.len() as u32;
    let mut expected_bytes_vec = Vec::new();
    expected_bytes_vec.extend_from_slice(&message_len.to_be_bytes());
    expected_bytes_vec.extend_from_slice(&expected_message_payload);

    let expected_bytes: &'static [u8] = Box::leak(expected_bytes_vec.into_boxed_slice());

    let socket = MockSocket::new(expected_bytes, SUCCESS_RESPONSE);
    let mut client = Client::with_read_write(Box::new(socket));

    client
        .add_identity_with_constraints(
            &private_key,
            &[
                AddIdentityConstraint::Lifetime(timeout_duration),
                AddIdentityConstraint::Confirm,
            ],
        )
        .expect("failed to add identity with multiple constraints");
}
