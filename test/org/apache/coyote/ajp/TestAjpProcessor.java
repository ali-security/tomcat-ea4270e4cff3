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
package org.apache.coyote.ajp;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class TestAjpProcessor extends AjpBaseTest {

    /*
     * When a request that declares a request body is rejected before the body
     * is read, the processing thread must not block waiting for a body packet
     * that the proxy may never send (e.g. because the end user never provided
     * the request body). The response must be completed and the connection
     * closed without the body being sent.
     */
    @Test(timeout = 60000)
    public void testMissingBodyAfterRejectedRequest() throws Exception {

        Tomcat tomcat = getTomcatInstance();
        // Use a long timeout so a blocked processing thread is clearly detectable
        Assert.assertTrue(tomcat.getConnector().setProperty("connectionTimeout", "30000"));

        RecordingServlet servlet = startTomcat();

        SimpleAjpClient ajpClient = new SimpleAjpClient();
        ajpClient.setPort(getPort());
        ajpClient.connect();

        // The request is rejected because of the invalid host name
        ajpClient.setMethod("POST");
        ajpClient.setUri("/rejected");
        TesterAjpMessage forwardMessage = ajpClient.createForwardMessage();
        forwardMessage.addHeader("Host", "invalid_host");
        forwardMessage.addHeader("Content-Length", "10");
        forwardMessage.end();

        long start = System.nanoTime();

        // Only the request headers are sent. The request body packet is never
        // sent.
        TesterAjpMessage responseHeaders = ajpClient.sendMessage(forwardMessage);
        TestAbstractAjpProcessor.validateResponseHeaders(responseHeaders, 400, "400");
        // End of response. The connection is not to be re-used.
        Assert.assertFalse(readToEndOfResponse(ajpClient));

        // The response must be completed without waiting for the request body
        long durationMillis = (System.nanoTime() - start) / 1000000;
        Assert.assertTrue("The processing thread blocked waiting for the request body for [" +
                durationMillis + "] ms", durationMillis < 10000);

        Assert.assertFalse("The rejected request was processed: " + servlet.getUris(),
                servlet.getUris().contains("/rejected"));

        ajpClient.disconnect();
    }


    private RecordingServlet startTomcat() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RecordingServlet servlet = new RecordingServlet();
        Tomcat.addServlet(ctx, "recording", servlet);
        ctx.addServletMappingDecoded("/", "recording");

        tomcat.start();

        return servlet;
    }


    /*
     * Reads any remaining messages of the current response up to and including
     * the end of response message and returns the reuse flag of that message.
     */
    private static boolean readToEndOfResponse(SimpleAjpClient ajpClient) throws IOException {
        while (true) {
            TesterAjpMessage message = ajpClient.readMessage();
            byte type = message.readByte();
            if (type == Constants.JK_AJP13_END_RESPONSE) {
                return message.readByte() != 0;
            }
            // Ignore any response body chunks
            Assert.assertEquals(Constants.JK_AJP13_SEND_BODY_CHUNK, type);
        }
    }


    static final class RecordingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final List<String> uris = new CopyOnWriteArrayList<>();

        @Override
        protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            uris.add(req.getRequestURI());
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }

        List<String> getUris() {
            return uris;
        }
    }
}
