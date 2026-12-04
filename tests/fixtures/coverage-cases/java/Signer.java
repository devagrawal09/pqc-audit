import java.security.KeyPairGenerator;

public class Signer {
  public static void main(String[] args) throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
    g.initialize(2048);
    g.generateKeyPair();
  }
}
