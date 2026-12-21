/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

/**
 * A client that sends a large number of 'overhead' frames (SETTINGS, PING,
 * PRIORITY) without making requests consumes server resources without doing
 * any useful work. Such a connection must be closed with an ENHANCE_YOUR_CALM
 * error (CVE-2019-0199).
 */
public class TestHttp2Overhead extends Http2TestBase {

    private static final int ATTACK_FRAME_COUNT = 100;

    private static final byte[] PING_PAYLOAD = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };


    @Test
    public void testExcessiveSettingsFrames() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
                sendSettings(0, false, new SettingValue(Setting.MAX_FRAME_SIZE.getId(),
                        ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE));
                // Read the reply before the next write. Writing to a
                // connection the server has closed can reset it and discard
                // the unread GOAWAY.
                parser.readFrame(true);
                if (output.getTrace().contains("0-Goaway-")) {
                    break;
                }
            }
            sendPing(0, false, PING_PAYLOAD);
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        assertConnectionClosedForOverhead();
    }


    @Test
    public void testExcessivePingFrames() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < ATTACK_FRAME_COUNT; i++) {
                sendPing(0, false, PING_PAYLOAD);
            }
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        String trace = output.getTrace();
        try {
            int frameCount = 0;
            while (!trace.contains("0-Goaway-") && frameCount < ATTACK_FRAME_COUNT + 10) {
                parser.readFrame(true);
                trace = output.getTrace();
                frameCount++;
            }
        } catch (IOException ioe) {
            // The server closed the connection
            trace = output.getTrace();
        }
        assertGoawayEnhanceYourCalm(trace);
    }


    /*
     * A small number of SETTINGS frames along with normal requests must not
     * trigger the overhead protection.
     */
    @Test
    public void testNormalUsageAllowed() throws Exception {
        http2Connect();

        for (int i = 0; i < 5; i++) {
            sendSettings(0, false, new SettingValue(Setting.MAX_FRAME_SIZE.getId(),
                    ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE));
            int streamId = 3 + (2 * i);
            sendSimpleGetRequest(streamId);
            String trace;
            int frameCount = 0;
            do {
                parser.readFrame(true);
                trace = output.getTrace();
                frameCount++;
            } while (!trace.contains(streamId + "-EndOfStream") && !trace.contains("0-Goaway-") &&
                    frameCount < 100);
            Assert.assertFalse(trace, trace.contains("0-Goaway-"));
            Assert.assertTrue(trace, trace.contains(streamId + "-EndOfStream"));
            output.clearTrace();
        }
    }


    /*
     * Empty DATA frames must not reduce the overhead count, otherwise they can
     * be used to hide a Rapid Reset attack (HEADERS, empty DATA frames,
     * RST_STREAM) from the overhead protection.
     */
    @Test
    public void testEmptyDataFramesWithResets() throws Exception {
        http2Connect();

        ByteArrayOutputStream attack = new ByteArrayOutputStream();
        for (int i = 0; i < 50; i++) {
            int streamId = 3 + (2 * i);
            byte[] headersFrameHeader = new byte[9];
            ByteBuffer headersPayload = ByteBuffer.allocate(128);
            buildPostRequest(headersFrameHeader, headersPayload, false, new byte[9],
                    ByteBuffer.allocate(0), null, streamId);
            attack.write(headersFrameHeader);
            attack.write(headersPayload.array(), headersPayload.arrayOffset(), headersPayload.limit());
            for (int j = 0; j < 5; j++) {
                attack.write(buildEmptyDataFrame(streamId));
            }
            attack.write(buildRstFrame(streamId));
        }
        attack.write(buildPingFrame());

        try {
            os.write(attack.toByteArray());
            os.flush();
        } catch (IOException ioe) {
            // Expected once the server has closed the connection
        }

        assertConnectionClosedForOverhead();
    }


    /*
     * Small request bodies sent as a single, final DATA frame are normal
     * traffic and must not trigger the overhead protection.
     */
    @Test
    public void testSmallFinalDataFramesAllowed() throws Exception {
        http2Connect();

        for (int i = 0; i < 20; i++) {
            int streamId = 3 + (2 * i);
            sendSimplePostRequest(streamId, null);
            String trace;
            int frameCount = 0;
            do {
                parser.readFrame(true);
                trace = output.getTrace();
                frameCount++;
            } while (!trace.contains(streamId + "-EndOfStream") && !trace.contains("0-Goaway-") &&
                    frameCount < 100);
            Assert.assertFalse(trace, trace.contains("0-Goaway-"));
            Assert.assertTrue(trace, trace.contains(streamId + "-EndOfStream"));
            output.clearTrace();
        }
    }


    private static byte[] buildEmptyDataFrame(int streamId) {
        byte[] dataFrame = new byte[9];
        // Zero length, type DATA (0), no flags
        ByteUtil.set31Bits(dataFrame, 5, streamId);
        return dataFrame;
    }


    private static byte[] buildRstFrame(int streamId) {
        byte[] rstFrame = new byte[13];
        rstFrame[2] = 0x04;
        rstFrame[3] = FrameType.RST.getIdByte();
        ByteUtil.set31Bits(rstFrame, 5, streamId);
        ByteUtil.setFourBytes(rstFrame, 9, Http2Error.CANCEL.getCode());
        return rstFrame;
    }


    private static byte[] buildPingFrame() {
        byte[] pingFrame = new byte[9 + PING_PAYLOAD.length];
        ByteUtil.setThreeBytes(pingFrame, 0, PING_PAYLOAD.length);
        pingFrame[3] = FrameType.PING.getIdByte();
        System.arraycopy(PING_PAYLOAD, 0, pingFrame, 9, PING_PAYLOAD.length);
        return pingFrame;
    }


    private void assertConnectionClosedForOverhead() throws Exception {
        String trace = output.getTrace();
        try {
            // Read until the server closes the connection or responds to the
            // PING sent after the SETTINGS frames.
            while (!trace.contains("0-Goaway-") && !trace.contains("0-Ping-Ack-")) {
                parser.readFrame(true);
                trace = output.getTrace();
            }
        } catch (IOException ioe) {
            // The server closed the connection
            trace = output.getTrace();
        }

        // If the PING was acknowledged the server continued to process frames
        // after the overhead limit should have been exceeded.
        Assert.assertFalse("Connection was not closed: " + trace, trace.contains("0-Ping-Ack-"));
        assertGoawayEnhanceYourCalm(trace);
    }


    private static void assertGoawayEnhanceYourCalm(String trace) {
        int goawayStart = trace.indexOf("0-Goaway-");
        Assert.assertTrue("No GOAWAY received: " + trace, goawayStart > -1);
        String goaway = trace.substring(goawayStart);
        Assert.assertTrue(goaway, goaway.matches(
                "(?s)0-Goaway-\\[\\d+\\]-\\[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "\\]-\\[.*"));
    }
}
