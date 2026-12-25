  

  import java.security.*;

     import java.math.*;

      import java.net.*;

     import java.io.*;

  public class DHClient {

                public static int keyLength=64;

             static BufferedReader userentry=new BufferedReader(new InputStreamReader(System.in));

                  public static void main(String[] args) throws IOException {

                    SecureRandom sr=new SecureRandom();

                   BigInteger q=new BigInteger(keyLength,10,sr);

                 BigInteger a=new BigInteger(keyLength-1,sr);

                 BigInteger xa=new BigInteger(keyLength-1,sr); 

                 BigInteger ya=a.modPow(xa,q);

                   
            System.out.println("Enter host name or IP of server");

                String host=userentry.readLine();

                  Socket link=new Socket(host,11111);

                    BufferedReader in=new BufferedReader(
                  
                         new InputStreamReader(link.getInputStream()));

               PrintStream out=new PrintStream(link.getOutputStream());

                   out.println(q);

                   out.println(a);

                   out.println(ya);

                    BigInteger yb=new BigInteger(in.readLine()); 

                        BigInteger key=yb.modPow(xa,q);

                         System.out.println("The secrete key is:\n"+key);

                              // userentry.readLine();

                            }

                   }  




















