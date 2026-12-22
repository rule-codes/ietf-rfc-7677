import IETF_RFC_7677
import Testing

enum `IETF.RFC.7677.Mechanism Tests` {}

extension `IETF.RFC.7677.Mechanism Tests` {
    @Suite struct Test {
        @Suite struct Unit {}
        @Suite struct `Edge Case` {}
    }
}

extension `IETF.RFC.7677.Mechanism Tests`.Test {

    static let first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"

    static let server = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"

    static let final =
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="

    static let verifier = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="

    static func exchange() throws -> IETF.RFC.`5802`.Exchange {
        try IETF.RFC.`5802`.Exchange(first: .init(first), server: .init(server), final: .init(final))
    }

    static func credential(_ password: String, for exchange: IETF.RFC.`5802`.Exchange) throws -> IETF.RFC.`5802`.Credential {
        try IETF.RFC.`7677`.Mechanism.sha256.credential(
            password: .init(password),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
    }
}

extension `IETF.RFC.7677.Mechanism Tests`.Test.Unit {

    typealias Test = `IETF.RFC.7677.Mechanism Tests`.Test

    @Test
    func `the mechanism is named SCRAM-SHA-256`() {
        #expect(IETF.RFC.`7677`.Mechanism.sha256.name == "SCRAM-SHA-256")
    }

    @Test
    func `the client of RFC 7677 section 3 sends its final message and accepts the signature`() throws {
        let mechanism = IETF.RFC.`7677`.Mechanism.sha256
        let first = try IETF.RFC.`5802`.Message.Client.First(Test.first)
        let server = try IETF.RFC.`5802`.Message.Server.First(Test.server)
        let keys = try mechanism.keys(password: .init("pencil"), salt: server.salt, iterations: server.iterations)
        let final = try mechanism.final(after: first, server, keys: keys)
        #expect(final.text == Test.final)
        let exchange = IETF.RFC.`5802`.Exchange(first: first, server: server, final: final)
        #expect(mechanism.verify(try IETF.RFC.`5802`.Message.Server.Final(Test.verifier), for: exchange, keys: keys))
    }

    @Test
    func `the server of RFC 7677 section 3 accepts the proof and signs`() throws {
        let exchange = try Test.exchange()
        let credential = try Test.credential("pencil", for: exchange)
        #expect(IETF.RFC.`7677`.Mechanism.sha256.verify(exchange, credential: credential))
        #expect(IETF.RFC.`7677`.Mechanism.sha256.final(for: exchange, credential: credential).text == Test.verifier)
    }
}

extension `IETF.RFC.7677.Mechanism Tests`.Test.`Edge Case` {

    typealias Test = `IETF.RFC.7677.Mechanism Tests`.Test

    @Test
    func `the server refuses a wrong password`() throws {
        let exchange = try Test.exchange()
        let credential = try Test.credential("Pencil", for: exchange)
        #expect(!IETF.RFC.`7677`.Mechanism.sha256.verify(exchange, credential: credential))
    }

    @Test
    func `the client refuses a signature of SCRAM-SHA-1`() throws {
        let exchange = try Test.exchange()
        let keys = try IETF.RFC.`5802`.Mechanism.sha1.keys(
            password: .init("pencil"),
            salt: exchange.server.salt,
            iterations: exchange.server.iterations
        )
        #expect(
            !IETF.RFC.`5802`.Mechanism.sha1.verify(
                try IETF.RFC.`5802`.Message.Server.Final(Test.verifier),
                for: exchange,
                keys: keys
            )
        )
    }
}
