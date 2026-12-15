public import IETF_RFC_2104
public import IETF_RFC_5802

extension IETF.RFC.`5802`.Mechanism {

    public static let sha256 = Self(name: "SCRAM-SHA-256", hmac: IETF.RFC.`2104`.HMAC(.sha256))
}
