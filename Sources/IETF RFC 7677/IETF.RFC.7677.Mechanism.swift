public import IETF_RFC_2104
public import IETF_RFC_5802

extension IETF.RFC.`7677` {

    @frozen public enum Mechanism {}
}

extension IETF.RFC.`7677`.Mechanism {

    public static let sha256 = IETF.RFC.`5802`.Mechanism(
        name: "SCRAM-SHA-256",
        hmac: IETF.RFC.`2104`.HMAC(.sha256)
    )
}
