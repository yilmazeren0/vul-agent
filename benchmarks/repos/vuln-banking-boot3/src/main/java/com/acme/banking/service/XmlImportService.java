package com.acme.banking.service;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

@Service
public class XmlImportService {
    public Document parseInvoiceXml(String xmlPayload) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xmlPayload)));
    }

    public XMLStreamReader openStaxReader(String xmlPayload) throws Exception {
        XMLInputFactory xif = XMLInputFactory.newInstance();
        return xif.createXMLStreamReader(new StringReader(xmlPayload));
    }
}
