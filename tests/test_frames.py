"""Unit tests for the frame codec, using RFC 6455 examples as oracles."""

import unittest

from ws_lab.frames import (
    CLOSE_MESSAGE_TOO_BIG,
    OP_BINARY,
    OP_CLOSE,
    OP_CONTINUATION,
    OP_PING,
    OP_TEXT,
    Frame,
    IncompleteFrame,
    MessageAssembler,
    ProtocolError,
    apply_mask,
    build_close_payload,
    decode_frame,
    encode_frame,
    parse_close_payload,
    validate_frame,
)


class RfcExampleFramesTest(unittest.TestCase):
    """RFC 6455 section 5.7 worked examples."""

    def test_unmasked_hello(self):
        wire = bytes([0x81, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F])
        frame, consumed = decode_frame(wire)
        self.assertEqual(consumed, len(wire))
        self.assertTrue(frame.fin)
        self.assertEqual(frame.opcode, OP_TEXT)
        self.assertFalse(frame.masked)
        self.assertEqual(frame.payload, b"Hello")
        self.assertEqual(encode_frame(b"Hello", OP_TEXT), wire)

    def test_masked_hello(self):
        wire = bytes([0x81, 0x85, 0x37, 0xFA, 0x21, 0x3D,
                      0x7F, 0x9F, 0x4D, 0x51, 0x58])
        frame, consumed = decode_frame(wire)
        self.assertEqual(consumed, len(wire))
        self.assertTrue(frame.masked)
        self.assertEqual(frame.payload, b"Hello")
        mask_key = bytes([0x37, 0xFA, 0x21, 0x3D])
        self.assertEqual(encode_frame(b"Hello", OP_TEXT, mask_key=mask_key), wire)

    def test_fragmented_hello_example(self):
        # Section 5.7: "Hel" (FIN=0, text) then "lo" (FIN=1, continuation).
        first, _ = decode_frame(bytes([0x01, 0x03]) + b"Hel")
        second, _ = decode_frame(bytes([0x80, 0x02]) + b"lo")
        assembler = MessageAssembler()
        self.assertIsNone(assembler.feed(first))
        self.assertEqual(assembler.feed(second), (OP_TEXT, b"Hello"))

    def test_ping_pong_examples(self):
        ping, _ = decode_frame(bytes([0x89, 0x05]) + b"Hello")
        pong, _ = decode_frame(bytes([0x8A, 0x05]) + b"Hello")
        self.assertEqual(ping.opcode, OP_PING)
        self.assertEqual(pong.payload, b"Hello")


class LengthEncodingTest(unittest.TestCase):
    def test_length_boundaries_round_trip(self):
        for size in (0, 125, 126, 65535, 65536):
            payload = bytes(i % 251 for i in range(size))
            for mask_key in (None, b"\x01\x02\x03\x04"):
                with self.subTest(size=size, masked=mask_key is not None):
                    wire = encode_frame(payload, OP_BINARY, mask_key=mask_key)
                    frame, consumed = decode_frame(wire)
                    self.assertEqual(consumed, len(wire))
                    self.assertEqual(frame.payload, payload)
                    self.assertEqual(frame.masked, mask_key is not None)

    def test_length_marker_bytes(self):
        self.assertEqual(encode_frame(b"x" * 125)[1] & 0x7F, 125)
        self.assertEqual(encode_frame(b"x" * 126)[1] & 0x7F, 126)
        self.assertEqual(encode_frame(b"x" * 65535)[1] & 0x7F, 126)
        self.assertEqual(encode_frame(b"x" * 65536)[1] & 0x7F, 127)

    def test_non_minimal_length_rejected(self):
        # 126 marker but actual length 5: RFC requires minimal encoding.
        wire = bytes([0x81, 126, 0x00, 0x05]) + b"Hello"
        with self.assertRaises(ProtocolError):
            decode_frame(wire)

    def test_incomplete_frame(self):
        with self.assertRaises(IncompleteFrame):
            decode_frame(bytes([0x81]))
        with self.assertRaises(IncompleteFrame):
            decode_frame(bytes([0x81, 0x05]) + b"Hel")


class MaskingTest(unittest.TestCase):
    def test_mask_unmask_identity(self):
        data = b"the quick brown fox jumps over the lazy dog"
        key = b"\xde\xad\xbe\xef"
        self.assertEqual(apply_mask(apply_mask(data, key), key), data)
        self.assertNotEqual(apply_mask(data, key), data)


class ValidateFrameTest(unittest.TestCase):
    def test_unmasked_client_frame_rejected(self):
        frame, _ = decode_frame(encode_frame(b"hi", OP_TEXT))
        with self.assertRaises(ProtocolError) as ctx:
            validate_frame(frame, expect_masked=True)
        self.assertEqual(ctx.exception.close_code, 1002)

    def test_masked_server_frame_rejected(self):
        frame, _ = decode_frame(encode_frame(b"hi", OP_TEXT, mask_key=b"1234"))
        with self.assertRaises(ProtocolError):
            validate_frame(frame, expect_masked=False)

    def test_rsv_bits_rejected(self):
        # FIN + RSV1 + text, empty payload.
        frame, _ = decode_frame(bytes([0xC1, 0x00]))
        self.assertEqual(frame.rsv, 0b100)
        with self.assertRaises(ProtocolError):
            validate_frame(frame, expect_masked=False)

    def test_fragmented_control_frame_rejected(self):
        frame, _ = decode_frame(encode_frame(b"x", OP_PING, fin=False))
        with self.assertRaises(ProtocolError):
            validate_frame(frame, expect_masked=False)

    def test_oversized_control_frame_rejected(self):
        frame, _ = decode_frame(encode_frame(b"x" * 126, OP_PING))
        with self.assertRaises(ProtocolError):
            validate_frame(frame, expect_masked=False)

    def test_unknown_opcode_rejected(self):
        frame, _ = decode_frame(bytes([0x83, 0x00]))  # opcode 3 is reserved
        with self.assertRaises(ProtocolError):
            validate_frame(frame, expect_masked=False)


class AssemblerTest(unittest.TestCase):
    def test_continuation_without_message_rejected(self):
        assembler = MessageAssembler()
        with self.assertRaises(ProtocolError):
            assembler.feed(Frame(fin=True, opcode=OP_CONTINUATION, payload=b"x"))

    def test_new_data_frame_during_fragment_rejected(self):
        assembler = MessageAssembler()
        assembler.feed(Frame(fin=False, opcode=OP_TEXT, payload=b"a"))
        with self.assertRaises(ProtocolError):
            assembler.feed(Frame(fin=True, opcode=OP_BINARY, payload=b"b"))

    def test_oversized_message_close_1009(self):
        assembler = MessageAssembler(max_message_size=10)
        assembler.feed(Frame(fin=False, opcode=OP_BINARY, payload=b"x" * 6))
        with self.assertRaises(ProtocolError) as ctx:
            assembler.feed(Frame(fin=True, opcode=OP_CONTINUATION,
                                 payload=b"y" * 6))
        self.assertEqual(ctx.exception.close_code, CLOSE_MESSAGE_TOO_BIG)


class ClosePayloadTest(unittest.TestCase):
    def test_round_trip(self):
        payload = build_close_payload(1000, "bye")
        self.assertEqual(parse_close_payload(payload), (1000, "bye"))

    def test_empty_payload_means_no_status(self):
        self.assertEqual(parse_close_payload(b""), (1005, ""))

    def test_one_byte_payload_rejected(self):
        with self.assertRaises(ProtocolError):
            parse_close_payload(b"\x03")

    def test_reserved_codes_must_not_be_sent(self):
        for code in (1005, 1006, 1015):
            with self.assertRaises(ValueError):
                build_close_payload(code)

    def test_close_opcode_constant(self):
        frame, _ = decode_frame(encode_frame(build_close_payload(1001), OP_CLOSE))
        self.assertEqual(parse_close_payload(frame.payload), (1001, ""))


if __name__ == "__main__":
    unittest.main()
