/*******************************************************************************
 * Copyright (c) 2016 Amazon Web Services.
 * <p>
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v2.0
 * and Eclipse Distribution License v1.0 which accompany this distribution.
 * <p>
 * The Eclipse Public License is available at
 * http://www.eclipse.org/legal/epl-v20.html
 * and the Eclipse Distribution License is available at
 * http://www.eclipse.org/org/documents/edl-v10.html.
 * <p>
 * Contributors:
 * Joe Magerramov (Amazon Web Services) - CoAP over TCP support.
 * Achim Kraus (Bosch Software Innovations GmbH) - add correlation context
 * Achim Kraus (Bosch Software Innovations GmbH) - add specific context util
 ******************************************************************************/
package org.eclipse.californium.elements.tcp.netty;

import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;

import org.eclipse.californium.elements.EndpointContext;
import org.eclipse.californium.elements.RawData;
import org.eclipse.californium.elements.util.ClockUtil;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.util.List;

/**
 * Converts stream of bytes over TCP connection into distinct datagrams based on
 * CoAP over TCP spec.
 */
class DatagramFramer extends ByteToMessageDecoder {

	private final TcpContextUtil contextUtil;
	private final int maxRawMessageSize;

	/**
	 * Creates datagram framer.
	 * 
	 * @param contextUtil utility to create a {@link EndpointContext}. 
	 * @param maxRawMessageSize maximum raw messages size
	 * @since 4.0 (added parameter maxRawMessageSize)
	 */
	public DatagramFramer(TcpContextUtil contextUtil, int maxRawMessageSize) {
		this.contextUtil = contextUtil;
		this.maxRawMessageSize = maxRawMessageSize;
	}

	@Override
	protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) throws Exception {
		while (in.readableBytes() > 0) {
			byte firstByte = in.getByte(in.readerIndex());
			int lengthNibble = (firstByte & 0xF0) >>> 4;
			int tokenNibble = firstByte & 0x0F;

			int lengthFieldSize = getLengthFieldSize(lengthNibble);
			int coapHeaderSize = getCoapHeaderSize(lengthFieldSize, tokenNibble);
			if (in.readableBytes() < coapHeaderSize) {
				// Not enough data, no point in continuing.
				return;
			}

			long length = getBodyLength(in, lengthNibble, lengthFieldSize);
			length += coapHeaderSize;

			if (length > maxRawMessageSize) {
				throw new IllegalArgumentException(
						"TCP raw message length " + length + " exceeds " + maxRawMessageSize + "!");
			}

			if (in.readableBytes() < length) {
				// Whole body not available yet.
				return;
			}

			byte[] data = new byte[(int)length];
			in.readBytes(data);

			Channel channel = ctx.channel();
			EndpointContext endpointContext = contextUtil.buildEndpointContext(channel);
			RawData rawData = RawData.inbound(data, endpointContext, false, ClockUtil.nanoRealtime(),
					(InetSocketAddress) channel.localAddress());
			out.add(rawData);
		}
	}

	private int getLengthFieldSize(int len) {
		if (len > 15 || len < 0) {
			throw new IllegalArgumentException("Invalid len field: " + len);
		}

		if (len == 13) {
			return 1;
		} else if (len == 14) {
			return 2;
		} else if (len == 15) {
			return 4;
		} else {
			return 0;
		}
	}

	private long getBodyLength(ByteBuf in, int lengthNibble, int fieldSize) {
		byte data[] = new byte[fieldSize];
		in.getBytes(in.readerIndex() + 1, data);

		switch (fieldSize) {
		case 0:
			return lengthNibble;
		case 1:
			return new BigInteger(1, data).longValue() + 13;
		case 2:
			return new BigInteger(1, data).longValue() + 269;
		case 4:
			return new BigInteger(1, data).longValue() + 65805;
		default:
			throw new IllegalArgumentException("Invalid field size: " + fieldSize);
		}
	}

	private int getCoapHeaderSize(int lengthFieldSize, int tokenFieldSize) {
		// https://tools.ietf.org/html/draft-ietf-core-coap-tcp-tls-02
		// 2 4-bit nibbles (len + tlk_len) + length field + code field + token field.
		return 2 + lengthFieldSize + tokenFieldSize;
	}
}
