package com.spring.security.support;


import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

@SuppressWarnings("ALL")
@AutoConfigureMockMvc
public abstract class AbstractApiTest extends AbstractIntegrationTest {

    @Autowired
    protected MockMvc mockMvc;
    @Autowired
    protected ObjectMapper objectMapper;

    /** Read the Set-Cookie header value for a given cookie name. */
    protected String cookieValue(MockHttpServletResponse response, String name) {
        var headers = response.getHeaders("Set-Cookie");
        for (String h : headers) {
            if (h.startsWith(name + "=")) {
                int semi = h.indexOf(';');
                return semi > 0 ? h.substring(name.length() + 1, semi) : h.substring(name.length() + 1);
            }
        }
        return null;
    }

    /** Standard POST helper with JSON body. */
    protected MvcResult postJson(String url, Object body) throws Exception {
        return mockMvc.perform(post(url)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(body)))
                .andReturn();
    }
}