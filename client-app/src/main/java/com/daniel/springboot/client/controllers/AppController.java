package com.daniel.springboot.client.controllers;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.RestController;

import com.daniel.springboot.client.models.Message;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;



@RestController
public class AppController {

    @GetMapping("/list")
    public List<Message> list(){
        return Collections.singletonList(new Message("Test list message"));
    }

    @PostMapping("/create")
    public Message create(@RequestBody Message message){
        System.out.println("Mensaje recibido: " + message);
        return message;
    }

    @GetMapping("/authorized")
    public Map<String, String> authorized (@RequestParam String code) {
        
        return Collections.singletonMap("code", code);
    }
    
}
