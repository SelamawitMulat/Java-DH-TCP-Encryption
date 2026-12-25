

 import java.security.*;
  import java.math.*;
  import java.net.*;
  import java.io.*;

    public class DHServer {

        public static void main(String[] args) throws IOException {

        System.out.println("Start by listening on port no 11111");

               ServerSocket ss=new ServerSocket(11111);

                  Socket link=ss.accept();


         BufferedReader in=new BufferedReader(new InputStreamReader(link.getInputStream()));

            PrintStream out=new PrintStream(link.getOutputStream());

          BigInteger q=new BigInteger(in.readLine());

           BigInteger a=new BigInteger(in.readLine()); 

             BigInteger ya=new BigInteger(in.readLine());

               SecureRandom sr=new SecureRandom();

               BigInteger xb=new BigInteger(q.bitLength()-1,sr);

             BigInteger yb=a.modPow(xb,q);

             out.println(yb);

             BigInteger key=ya.modPow(xb,q);

                     System.out.println("The secrete key with"+link.getInetAddress().toString()+"is\n"+key);

              //int c=System.in.read();

             }

        } 

